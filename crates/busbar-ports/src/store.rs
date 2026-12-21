// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side store port wrapper over `busbar_contract::persistence::PersistenceBackend`.

use std::sync::Arc;

pub struct StoreHandle {
    pub backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
}

impl StoreHandle {
    /// Store's declared maximum encoded `commit` request size (`max_out`), if any.
    #[must_use]
    pub fn max_commit_bytes(&self) -> Option<usize> {
        self.backend.max_commit_bytes()
    }
}
