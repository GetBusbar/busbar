// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The closed fault, status and limit numbers core uses for a far end and a connection.
//!
//! These names are core's own and are defined here: they moved out of the old plugin interface
//! folder `abi/`, whose `abi::transport` and `abi::transport::status` paths only re-export them
//! until `abi/` is deleted. Nothing here is part of the plugin interface.

pub use super::fields;

/// Maximum UTF-8 byte length of a numbering key.
pub const MAX_NAMESPACE_BYTES: usize = 128;

/// The numbers that cross the plugin boundary live once, in the sdk (`busbar_plugin_sdk::codes`).
pub use busbar_plugin_sdk::codes::transport::{
    EXT_OFFERED_POINTS, FAULT_CALLER, FAULT_HARD, FAULT_HEALTHY, FAULT_NONE, FAULT_RATE_LIMIT,
    FAULT_TRANSIENT, STATUS_CALLER_FAULT, STATUS_FAR_END_FAULT, STATUS_OTHER, STATUS_SUCCESS,
};
