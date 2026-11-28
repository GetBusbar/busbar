// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Secret error kinds.
//!
//! These names are core's own and are defined here: they moved out of the old plugin interface
//! folder `abi/`, whose `abi::secret` path only re-exports them until `abi/` is deleted. Nothing
//! here is part of the plugin interface.

/// The numbers that cross the plugin boundary live once, in the sdk (`busbar_plugin_sdk::codes`).
pub use busbar_plugin_sdk::codes::secret::{
    ERROR_KIND_DENIED, ERROR_KIND_INTERNAL, ERROR_KIND_INVALID, ERROR_KIND_NOT_FOUND,
};
