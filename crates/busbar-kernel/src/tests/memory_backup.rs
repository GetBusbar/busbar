// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Backup and restore of the in-tree memory store, for core's own restore tests (#331). Kept out of
//! `memory_backend.rs`, which the plugin test crate also compiles and which never restores.

use crate::real_store::memory_backend::{MemoryBackend, State};

/// A consistent point-in-time copy of the whole dataset, as a backend's own backup tooling takes
/// it: every row, every generation record and every writer's slot rows. The dataset identity and
/// the store clock are not in it, exactly as a real restore keeps the database and its clock.
pub(crate) struct Backup(State);

impl MemoryBackend {
    fn held(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Take a [`Backup`] of the dataset as it stands now.
    pub(crate) fn backup(&self) -> Backup {
        let state = self.held();
        Backup(State {
            rows: state.rows.clone(),
            generations: state.generations.clone(),
            slots: state.slots.clone(),
        })
    }

    /// Restore `backup` over the dataset, off-node, as an operator does with the backend's own
    /// tooling: everything written after the backup is gone.
    pub(crate) fn restore(&self, backup: &Backup) {
        let mut state = self.held();
        state.rows = backup.0.rows.clone();
        state.generations = backup.0.generations.clone();
        state.slots = backup.0.slots.clone();
    }
}
