// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use busbar_contract::plugin_rows::PluginRows;

use crate::PluginRegistry;

// The registry's `PluginRows` impl is read off the request path: `off_path::rows`.

#[must_use]
pub fn registry_of(rows: &dyn PluginRows) -> Option<&PluginRegistry> {
    rows.as_any().downcast_ref::<PluginRegistry>()
}

#[must_use]
pub fn registry_arc(rows: Arc<dyn PluginRows>) -> Option<Arc<PluginRegistry>> {
    rows.into_any().downcast::<PluginRegistry>().ok()
}
