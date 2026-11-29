// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The role-binding keys one App generation has bound ([`super::App::bound_key`]): each principal's
//! key is synthesized once per generation, then reused by every admission of that principal.
//!
//! What a key is computed from, and why reuse is exact:
//! - the principal as the admission path states it: its provider (`module`), its `id` and its roles
//!   in the order asserted. They are the lookup key, compared in full on every hit (the hash only
//!   finds the run of entries sharing it), so a key is never handed to another principal;
//! - the generation's `role_bindings`, immutable once the App is shared. The table lives in the
//!   App and a clone of an App starts EMPTY, so a generation built by cloning its predecessor and
//!   re-binding never sees its predecessor's keys;
//! - the grant kinds the loaded plane images declare (process-wide, additive). Each entry keeps the
//!   kinds' epoch it was computed in and is recomputed once they change.
//!
//! Nothing per request (clock, credential, request bytes) goes into a key. Bounded: past
//! [`CAPACITY`] principals a generation computes a key per admission again, as before.
//!
//! A hit takes no lock: the table is [`SHARDS`] published shards (`arc_swap`), each an immutable
//! run of entries sorted by hash; a hit loads its shard (no write to a line another core reads)
//! and searches it. A first sighting copies its shard with the new entry and publishes the copy by
//! compare-and-swap, retrying on a concurrent publication, so no insert is lost and none is
//! doubled. The copy is one shard's entries (about [`CAPACITY`] / [`SHARDS`] `Arc`s), once per
//! principal per generation.

use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use busbar_contract::records::VirtualKey;

/// Principals one generation remembers.
const CAPACITY: usize = 4096;

/// Published shards of the table; a principal's shard is picked by its hash.
const SHARDS: usize = 64;

struct Bound {
    /// The principal's hash: the shard's sort key, never its identity.
    hash: u64,
    module: Box<str>,
    id: String,
    roles: Vec<String>,
    /// [`crate::plane_grants::grant::described_epoch`] read before `key` was computed.
    epoch: u64,
    key: Option<Arc<VirtualKey>>,
}

impl Bound {
    fn is<'r>(&self, module: &str, id: &str, mut roles: impl Iterator<Item = &'r str>) -> bool {
        if &*self.module != module || self.id != id {
            return false;
        }
        for held in &self.roles {
            if roles.next() != Some(held.as_str()) {
                return false;
            }
        }
        roles.next().is_none()
    }
}

/// One shard as published: its entries sorted by hash. Never written once published.
type Shard = Vec<Arc<Bound>>;

/// The entries of `shard` whose hash is `hash` (principals that share a hash sit side by side).
fn run(shard: &[Arc<Bound>], hash: u64) -> &[Arc<Bound>] {
    let from = shard.partition_point(|bound| bound.hash < hash);
    let to = from + shard[from..].partition_point(|bound| bound.hash == hash);
    &shard[from..to]
}

/// The table one generation holds. `entries` counts every principal in every shard (reserved
/// before an insert is published, released if the insert is not), so it never passes
/// [`CAPACITY`], however the principals' hashes fall.
pub(crate) struct BoundKeys {
    hasher: foldhash::fast::RandomState,
    shards: [ArcSwapOption<Shard>; SHARDS],
    entries: AtomicUsize,
}

impl Default for BoundKeys {
    fn default() -> Self {
        Self {
            hasher: Default::default(),
            shards: std::array::from_fn(|_| ArcSwapOption::empty()),
            entries: AtomicUsize::new(0),
        }
    }
}

/// A clone is a new generation's table: empty (see the module docs).
impl Clone for BoundKeys {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// What publishing a first sighting does to its shard.
#[derive(Clone, Copy)]
enum Change {
    /// Insert the principal (a reserved slot under [`CAPACITY`] pays for it).
    Insert,
    /// Replace the principal's entry at this index (computed under an older epoch).
    Refresh(usize),
}

impl BoundKeys {
    fn shard(&self, hash: u64) -> &ArcSwapOption<Shard> {
        &self.shards[(hash as usize) % SHARDS]
    }

    pub(super) fn get<'r, I>(
        &self,
        module: &str,
        id: &str,
        roles: &impl Fn() -> I,
        role_bindings: &crate::config::RoleBindings,
    ) -> Option<Arc<VirtualKey>>
    where
        I: Iterator<Item = &'r str>,
    {
        let hash = {
            let mut hasher = self.hasher.build_hasher();
            module.hash(&mut hasher);
            id.hash(&mut hasher);
            let mut count = 0usize;
            for role in roles() {
                role.hash(&mut hasher);
                count += 1;
            }
            hasher.write_usize(count);
            hasher.finish()
        };
        self.get_hashed(hash, module, id, roles, role_bindings)
    }

    /// [`Self::get`] once the principal's hash is known. The hash only picks the shard and the run
    /// in it: the entry served is the one whose module, id and every role (in order, and no more
    /// of them) equal the principal's, so principals whose hashes collide never share a key.
    fn get_hashed<'r, I>(
        &self,
        hash: u64,
        module: &str,
        id: &str,
        roles: &impl Fn() -> I,
        role_bindings: &crate::config::RoleBindings,
    ) -> Option<Arc<VirtualKey>>
    where
        I: Iterator<Item = &'r str>,
    {
        let epoch = crate::plane_grants::grant::described_epoch();
        let hit = {
            // A published shard, read without a lock: no line another core reads is written.
            let shard = self.shard(hash).load();
            shard.as_deref().and_then(|shard| {
                run(shard, hash)
                    .iter()
                    .find(|bound| bound.epoch == epoch && bound.is(module, id, roles()))
                    .map(|bound| bound.key.clone())
            })
        };
        match hit {
            Some(key) => key,
            None => self.bind(hash, epoch, module, id, roles(), role_bindings),
        }
    }

    /// First sight of this principal in this generation (or in this epoch of the declared kinds):
    /// synthesize its key and keep it, unless the table already holds [`CAPACITY`] principals:
    /// then the key is this request's alone (synthesized per request, as before the table), never
    /// refused and never another principal's.
    #[cold]
    #[inline(never)]
    fn bind<'r>(
        &self,
        hash: u64,
        epoch: u64,
        module: &str,
        id: &str,
        roles: impl Iterator<Item = &'r str>,
        role_bindings: &crate::config::RoleBindings,
    ) -> Option<Arc<VirtualKey>> {
        let principal = crate::auth::Principal {
            id: id.into(),
            name: None,
            roles: roles.map(String::from).collect(),
            ttl_secs: None,
        };
        let key = crate::governance::synthesize_bound_key(module, &principal, role_bindings);
        // The publication is a compare-and-swap on a cell every core reads (and the reservation
        // one on the count): once per principal per generation, never on a hit.
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
        let fresh = Arc::new(Bound {
            hash,
            module: module.into(),
            id: principal.id,
            roles: principal.roles,
            epoch,
            key: key.clone(),
        });
        let cell = self.shard(hash);
        let mut reserved = false;
        let mut current = cell.load_full();
        loop {
            let held: &[Arc<Bound>] = current.as_deref().map_or(&[][..], Vec::as_slice);
            let from = held.partition_point(|bound| bound.hash < hash);
            let found = run(held, hash)
                .iter()
                .position(|bound| bound.is(module, id, fresh.roles.iter().map(String::as_str)));
            let change = match found {
                // Keep the newest epoch's key; one computed under an older epoch never replaces it.
                Some(at) if held[from + at].epoch < epoch => Change::Refresh(from + at),
                Some(_) => break,
                None if reserved => Change::Insert,
                None => {
                    reserved = self
                        .entries
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                            (n < CAPACITY).then_some(n + 1)
                        })
                        .is_ok();
                    // A new principal while the table is full: this request's key alone.
                    if !reserved {
                        return key;
                    }
                    Change::Insert
                }
            };
            let mut next = Vec::with_capacity(held.len() + 1);
            next.extend(held.iter().cloned());
            match change {
                Change::Insert => {
                    // After the run of this hash: the shard stays sorted.
                    let at = from + run(held, hash).len();
                    next.insert(at, Arc::clone(&fresh));
                }
                Change::Refresh(at) => next[at] = Arc::clone(&fresh),
            }
            let next = Some(Arc::new(next));
            let previous = cell.compare_and_swap(&current, next);
            let swapped = match (&*previous, &current) {
                (Some(previous), Some(current)) => Arc::ptr_eq(previous, current),
                (None, None) => true,
                _ => false,
            };
            if swapped {
                if matches!(change, Change::Insert) {
                    reserved = false;
                }
                break;
            }
            // Another first sighting published this shard first: judge again against its copy.
            current = arc_swap::Guard::into_inner(previous);
        }
        if reserved {
            // Reserved for an insert a concurrent publication made unnecessary.
            self.entries.fetch_sub(1, Ordering::AcqRel);
        }
        key
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "../tests/bound_keys_table_tests.rs"]
mod tests;
