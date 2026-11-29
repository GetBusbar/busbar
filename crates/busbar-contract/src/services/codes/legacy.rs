// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LEGACY HOST SERVICE CODES (moved out of the old plugin interface folder `abi/`, `abi::host::service`).
//!
//! THE HOST SERVICES (`BUSBAR-1.6.0.md` THE DESIGN, host services): the answer codes, spans and handles
//! of the host services a plugin calls beyond the connector, each named by its dotted service name.

/// The number of each host service.
pub mod op {
    /// `trust.decide`.
    pub const TRUST_DECIDE: u32 = 25;
}

/// THE ONE TRUST VOCABULARY (`trust.serves`'s value, and `abi::plane::RefusalIn::trust`): it serves.
pub const DISTRUST_NONE: u64 = busbar_plugin_sdk::plane::DISTRUST_NONE as u64;
/// The instance declares no such counterparty.
pub const DISTRUST_UNKNOWN: u64 = busbar_plugin_sdk::plane::DISTRUST_UNKNOWN as u64;
/// The counterparty was never sighted: nothing is pinned to judge by.
pub const DISTRUST_UNSIGHTED: u64 = busbar_plugin_sdk::plane::DISTRUST_UNSIGHTED as u64;
/// The counterparty is quarantined: its last sighting drifted from its pin.
pub const DISTRUST_QUARANTINED: u64 = busbar_plugin_sdk::plane::DISTRUST_QUARANTINED as u64;
/// The item is known (sighted) and was never approved: a known item ungranted (a 403's case).
pub const DISTRUST_NOT_APPROVED: u64 = busbar_plugin_sdk::plane::DISTRUST_NOT_APPROVED as u64;
/// The item is offered at another digest than the one approved (or at none).
pub const DISTRUST_CHANGED: u64 = busbar_plugin_sdk::plane::DISTRUST_CHANGED as u64;
/// The item was never sighted at this counterparty: an unknown item (a 404's case).
pub const DISTRUST_UNKNOWN_ITEM: u64 = busbar_plugin_sdk::plane::DISTRUST_UNKNOWN_ITEM as u64;

/// The numbers that cross the plugin boundary live once, in the sdk (`busbar_plugin_sdk::codes`).
pub use busbar_plugin_sdk::codes::service::{
    ticket_refused, TicketRefused, ABSENT, CLAIM_TAKEN, CLAIM_WON, FOUND, KEY_SATURATED,
    NODE_SATURATED, REFUSED_UNSERVED, TICKET_REFUSED_OTHER, TRUST_DRIFTED, TRUST_NEW,
    TRUST_QUARANTINED, TRUST_SAME, WORK_REFERENCE_LEN,
};
