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

/// The status classes and fault readings' old path: their definitions live in
/// [`crate::transport::codes`]. This re-export goes when `abi/` does.
pub use crate::transport::codes::{
    FAULT_CALLER, FAULT_HARD, FAULT_HEALTHY, FAULT_NONE, FAULT_RATE_LIMIT, FAULT_TRANSIENT,
    STATUS_CALLER_FAULT, STATUS_FAR_END_FAULT, STATUS_OTHER, STATUS_SUCCESS,
};

/// Bounded status namespace declarations, including opening numbering.
pub mod status;
