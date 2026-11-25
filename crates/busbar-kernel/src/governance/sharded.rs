// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The budget shards (WASTE-CORE-LIFECYCLE W6).
//!
//! A shard's map is private to this module, so every mutable access goes through
//! [`MapShard::write`], [`Sharded::write`], [`Sharded::write_all`] or [`Sharded::sweep_each`].
//! THE SWITCH (C3, one-way): nothing walks the shards to write the shared cells any more (their
//! counts leave in money tails as they are applied), so a write marks nothing.

use foldhash::HashMap;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use busbar_contract::kept::Text;

use super::GOV_SHARDS;

const _: () = assert!(
    GOV_SHARDS.is_power_of_two(),
    "a shard index is a key hash masked by GOV_SHARDS - 1"
);

/// One shard: a map from a cell's key to the cell. The key type is the owner's: the budget cells
/// are keyed by shared text (a charge names its cell by sharing the key).
pub(crate) struct MapShard<V, K = String> {
    map: RwLock<HashMap<K, V>>,
}

impl<V, K> Default for MapShard<V, K> {
    fn default() -> Self {
        Self {
            map: RwLock::new(HashMap::default()),
        }
    }
}

impl<V, K> MapShard<V, K> {
    /// A mutable view.
    #[inline]
    pub(crate) fn write(&self) -> RwLockWriteGuard<'_, HashMap<K, V>> {
        self.map.write().unwrap_or_else(|p| p.into_inner())
    }

    #[inline]
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, HashMap<K, V>> {
        self.map.read().unwrap_or_else(|p| p.into_inner())
    }
}

/// Put `cell` under the bucket `name` (hydration, recovery and corrections; never a served
/// request). A bucket the map already holds keeps its key, the name its charges, flights and
/// captures share, and takes the new cell. A bucket new to the map is keyed here: its name is
/// made shared once, and the map keeps it for the cell's life.
pub(crate) fn put<V>(map: &mut HashMap<Text, V>, name: &str, cell: V) {
    match map.get_mut(name) {
        Some(held) => *held = cell,
        None => {
            map.insert(Text::from(Arc::<str>::from(name)), cell);
        }
    }
}

pub(crate) struct Sharded<V, K = String> {
    shards: Box<[MapShard<V, K>; GOV_SHARDS]>,
}

impl<V, K> Sharded<V, K> {
    pub(super) fn new() -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| MapShard::default())),
        }
    }

    #[inline]
    fn shard_for(&self, key_id: &str) -> &MapShard<V, K> {
        &self.shards[self.shard_index(key_id)]
    }

    #[inline]
    pub(crate) fn shard_index(&self, key_id: &str) -> usize {
        (busbar_kernel::store::key_hash_u64(key_id) as usize) & (GOV_SHARDS - 1)
    }

    #[inline]
    pub(crate) fn shard_at(&self, idx: usize) -> &MapShard<V, K> {
        &self.shards[idx]
    }

    #[inline]
    pub(crate) fn write(&self, key_id: &str) -> RwLockWriteGuard<'_, HashMap<K, V>> {
        self.shard_for(key_id).write()
    }

    #[inline]
    pub(super) fn read(&self, key_id: &str) -> RwLockReadGuard<'_, HashMap<K, V>> {
        self.shard_for(key_id).read()
    }

    /// Test-only read for tests outside the governance module.
    #[cfg(test)]
    pub(crate) fn read_for_test(&self, key_id: &str) -> RwLockReadGuard<'_, HashMap<K, V>> {
        self.read(key_id)
    }

    /// Every shard, mutably.
    pub(super) fn write_all(&self) -> impl Iterator<Item = RwLockWriteGuard<'_, HashMap<K, V>>> {
        self.shards.iter().map(MapShard::write)
    }

    /// Every shard, mutably, one at a time, for the writer tick's sweep.
    pub(super) fn sweep_each(&self) -> impl Iterator<Item = RwLockWriteGuard<'_, HashMap<K, V>>> {
        self.shards.iter().map(MapShard::write)
    }

    #[cfg(test)]
    pub(super) fn shard_lock_for(&self, key_id: &str) -> &RwLock<HashMap<K, V>> {
        &self.shard_for(key_id).map
    }
}
