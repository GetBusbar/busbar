// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TRANSPORT KIND'S CONTRACT REMNANT (`BUSBAR-1.6.0.md` THE DESIGN, the connections section): its
//! version, its offered-points
//! record key, and the closed status-class and fault-reading numbers core uses for a far end.
//!
//! The carrier/framer memory ABI that once lived here (its ops table and its `in`/`out` payloads) is
//! gone: the transport kind's calls are `busbar-plugin-abi`'s records.

pub mod check;
pub mod fields;
pub mod listener_bindings;
pub mod route;

/// THE AUTH POINTS a transport offers and calls its bound auth at (THE DESIGN, "Auth points
pub use super::auth::{AuthPoints, POINT_HEAD, POINT_HEAD_BODY, POINT_PEER};

/// The transport kind's initial released ABI; v1.5.5 had no transport kind ABI.
/// Admission also requires the current layout fingerprint.
pub const ABI_VERSION: u32 = super::versions::TRANSPORT.raw();

/// THE OFFERED-POINTS RECORD: the key under which a transport's Statement `extensions` states
pub const EXT_OFFERED_POINTS: &str = "offered-points";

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

/// Bounded status namespace declarations, including opening numbering.
pub mod status;
