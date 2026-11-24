// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! REFUSE TO BOOT ON LEFTOVER PRE-RELEASE CUSTODY (M10 step B4, MONEY-COLD-PATH-BUILD §5 (b'),
//! designer ruling 6). Not called yet: the SWITCH commit calls [`leftover_custody`] at boot.

use std::sync::Arc;

use busbar_contract::{diagnostic::Coded, kinds::StoreError};

use crate::persistence::facade::CoreStore;

/// The record family that still holds pre-release custody, as the boot refusal names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyLeftover {
    /// `busbar.unitcp.v1` or `busbar.recover1`.
    pub namespace: &'static str,
    /// Unsettled records found in the first page of each partition of `namespace`.
    pub count: u64,
    /// A partition held more than one page, so `count` is a lower bound.
    pub more: bool,
    /// The raw key of the first unsettled record found.
    pub first_key: Vec<u8>,
}

impl CustodyLeftover {
    /// The coded boot refusal.
    #[must_use]
    pub fn refusal(&self) -> Coded {
        crate::diagnostics::BOOT_FATAL_ERROR.coded(self.namespace)
    }
}

/// Unwritten (red commit).
pub async fn leftover_custody(
    store: &Arc<CoreStore>,
) -> Result<Option<CustodyLeftover>, StoreError> {
    let _ = store;
    Ok(None)
}

#[cfg(test)]
#[path = "custody_leftover_tests.rs"]
mod tests;
