// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store port (IF §11.3): no store vocabulary of its own, the adapter is the kernel's
//! `busbar_contract::persistence::PersistenceBackend`. W0-ABI stub: frozen signatures, `todo!()` bodies; L3 fills it.

use std::sync::Arc;

pub struct StoreHandle {
    pub backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
}

impl StoreHandle {
    /// M16: the store's declared request bound (its describe `max_out`), the largest encoded `commit` it accepts;
    /// `None` when the backend declares none. Core sizes its commits under it.
    #[must_use]
    pub fn max_commit_bytes(&self) -> Option<usize> {
        self.backend.max_commit_bytes()
    }
}
