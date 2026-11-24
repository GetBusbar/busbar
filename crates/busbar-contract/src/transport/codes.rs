// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The closed fault, status and limit numbers core uses for a far end and a connection.
//!
//! These names are core's own and are defined here: they moved out of the old plugin interface
//! folder `abi/`, whose `abi::transport` and `abi::transport::status` paths only re-export them
//! until `abi/` is deleted. Nothing here is part of the plugin interface.

pub use super::fields;

/// Status class: success.
pub const STATUS_SUCCESS: u8 = 1;
/// Status class: the caller's fault.
pub const STATUS_CALLER_FAULT: u8 = 2;
/// Status class: the far end's fault.
pub const STATUS_FAR_END_FAULT: u8 = 3;
/// Status class: other.
pub const STATUS_OTHER: u8 = 4;

/// Fault reading: none stated — no reading, the status table decides. On a frame piece that table
pub const FAULT_NONE: u8 = 0;
/// Fault reading: the caller's own fault. The destination is healthy and nothing is recorded.
pub const FAULT_CALLER: u8 = 1;
/// Fault reading: a transient fault of the destination. Its cell counts it toward a trip, and the
pub const FAULT_TRANSIENT: u8 = 2;
/// Fault reading: the destination itself is down for every caller (its credential or its account
pub const FAULT_HARD: u8 = 3;
/// Fault reading: the destination is HEALTHY. It answered; the breaker records a SUCCESS against
pub const FAULT_HEALTHY: u8 = 4;
/// The destination throttled the request: transient health, rate-limit retry policy.
pub const FAULT_RATE_LIMIT: u8 = 5;

/// Maximum UTF-8 byte length of a numbering key.
pub const MAX_NAMESPACE_BYTES: usize = 128;

/// THE OFFERED-POINTS RECORD: the key under which a transport's Statement `extensions` states
/// the auth points it offers (moved out of `abi::transport`).
pub const EXT_OFFERED_POINTS: &str = "offered-points";
