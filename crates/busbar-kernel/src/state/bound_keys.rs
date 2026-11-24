// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The role-binding keys one App generation has bound ([`super::App::bound_key`]): each principal's
//! key is synthesized once per generation, then reused by every admission of that principal.
//!
//! What a key is computed from, and why reuse is exact:
//! - the principal as the admission path states it: its provider (`module`), its `id` and its roles
//!   in the order asserted. They are the lookup key, compared in full on every hit (the hash only
//!   finds the bucket), so a key is never handed to another principal;
//! - the generation's `role_bindings`, immutable once the App is shared. The table lives in the
//!   App and a clone of an App starts EMPTY, so a generation built by cloning its predecessor and
//!   re-binding never sees its predecessor's keys;
//! - the grant kinds the loaded plane images declare (process-wide, additive). Each entry keeps the
//!   kinds' epoch it was computed in and is recomputed once they change.
//!
//! Nothing per request (clock, credential, request bytes) goes into a key. Bounded: past
//! [`CAPACITY`] principals a generation computes a key per admission again, as before.

use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::{Arc, PoisonError, RwLock};

use busbar_contract::records::VirtualKey;

/// Principals one generation remembers.
const CAPACITY: usize = 4096;

struct Bound {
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

#[derive(Default)]
pub(crate) struct BoundKeys {
    hasher: foldhash::fast::RandomState,
    table: RwLock<foldhash::HashMap<u64, Vec<Bound>>>,
}

/// A clone is a new generation's table: empty (see the module docs).
impl Clone for BoundKeys {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl BoundKeys {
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
        let epoch = crate::plane_grants::grant::described_epoch();
        let hit = {
            let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
            table.get(&hash).and_then(|bucket| {
                bucket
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
    /// synthesize its key and keep it.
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
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        let full = table.len() >= CAPACITY;
        if let Some(bucket) = table.get_mut(&hash) {
            let held = bucket
                .iter()
                .position(|bound| bound.is(module, id, principal.roles.iter().map(String::as_str)));
            match held {
                // Keep the newest epoch's key; one computed under an older epoch never replaces it.
                Some(at) if bucket[at].epoch < epoch => {
                    bucket[at].epoch = epoch;
                    bucket[at].key = key.clone();
                }
                Some(_) => {}
                None => bucket.push(Bound {
                    module: module.into(),
                    id: principal.id,
                    roles: principal.roles,
                    epoch,
                    key: key.clone(),
                }),
            }
        } else if !full {
            table.insert(
                hash,
                vec![Bound {
                    module: module.into(),
                    id: principal.id,
                    roles: principal.roles,
                    epoch,
                    key: key.clone(),
                }],
            );
        }
        key
    }
}

#[cfg(test)]
#[path = "../tests/bound_keys_table_tests.rs"]
mod tests;
