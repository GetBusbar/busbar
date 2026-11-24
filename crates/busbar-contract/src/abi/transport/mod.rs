// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TRANSPORT KIND'S CONTRACT REMNANT (`BUSBAR-1.6.0.md` THE DESIGN, the connections section): its
//! version, its Statement tail (as the signed-manifest rendering reads it), its offered-points
//! record key, and the closed status-class and fault-reading numbers core uses for a far end.
//!
//! The carrier/framer memory ABI that once lived here (its ops table and its `in`/`out` payloads) is
//! gone: the transport kind's calls are `busbar-plugin-abi`'s records.

pub mod adopted_session;
pub mod check;
pub mod fields;
pub mod listener_bindings;
pub mod route;

/// THE AUTH POINTS a transport offers and calls its bound auth at (THE DESIGN, "Auth points
pub use super::auth::{AuthPoints, POINT_HEAD, POINT_HEAD_BODY, POINT_PEER};

use super::mechanism::call::AbiStr;
use super::mechanism::door::KindTailHead;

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

/// One claim's ROW: the per-scheme facts of the scheme the Statement's `claims` names at the same
/// index (the name itself is stated only there). The first claim is the entry's own. Two entries
/// claiming one scheme refuse boot.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Claim {
    /// Its selector forms, one code byte each (the transport vocabulary's numbering).
    pub selector_forms: AbiStr,
    /// Its outbound selector forms, one code byte each.
    pub egress_selector_forms: AbiStr,
    /// Its transport fact keys.
    pub facts: *const AbiStr,
    /// How many.
    pub facts_len: usize,
    /// Its status numbering (absent = none).
    pub status_namespace: AbiStr,
    /// `1` = it carries sessions.
    pub session: u8,
    /// `1` = a session on it caches its principal.
    pub session_bound: u8,
    /// What opens a session's first unit (`UNIT0_*`).
    pub unit0_trigger: u8,
    /// Which frame carries its status (`STATUS_AT_*`).
    pub status_at: u8,
    /// Alignment padding.
    pub _reserved: u32,
}

/// One status-table row: a code range of a claim's numbering and the class it means. The breaker
/// reads classes only, never a code band (the design's connections section).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct StatusRow {
    /// Index into [`TransportTail::claim_rows`] (and so into the Statement's `claims`).
    pub claim: u32,
    /// The lowest code, inclusive.
    pub lo: u32,
    /// The highest code, inclusive.
    pub hi: u32,
    /// The class (`STATUS_*`).
    pub class: u32,
}

/// One fault-table row: a code range of a claim's numbering and the fault reading it means to the
/// breaker (`FAULT_*`). The framer reads its own table to fill a frame piece's fault reading; the host reads
/// the piece's reading and never a code band. A separate table from the status rows on purpose: the
/// status class is the fee ruling's leg and is never bent to serve the breaker.
///
/// A claim that states status rows states fault rows too, or the load is refused
/// (`check::check_fault_cover`): an answer the framer can class it can also read for the breaker.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FaultRow {
    /// Index into [`TransportTail::claim_rows`] (and so into the Statement's `claims`).
    pub claim: u32,
    /// The lowest code, inclusive.
    pub lo: u32,
    /// The highest code, inclusive.
    pub hi: u32,
    /// The fault reading (`FAULT_CALLER` | `FAULT_TRANSIENT` | `FAULT_HARD` | `FAULT_HEALTHY` |
    /// `FAULT_RATE_LIMIT`).
    pub fault: u32,
}

/// One operator setting the transport reads, at its 1.5.5 path (the connector deals the value to
/// the plugin's `validate`/`open`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SettingDecl {
    /// The setting's config path.
    pub path: AbiStr,
    /// `SETTING_*`.
    pub kind: u32,
    /// Alignment padding.
    pub _reserved: u32,
    /// Its default, as text.
    pub default: AbiStr,
}

/// THE TRANSPORT'S STATEMENT TAIL: static facts, `'static` data.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TransportTail {
    /// The tail head.
    pub head: KindTailHead,
    /// `1` (a carrier) | `2` (a framer); a carrier's `composes_over` is empty.
    pub role: u32,
    /// `FRAMING_*`.
    pub framing: u32,
    /// `FACT_*` bits; any other bit refuses the load.
    pub facts: u32,
    /// The most handshake steps before the first unit.
    pub handshake_max_steps: u32,
    /// The claims a framer composes over (empty = directly over the host's socket); empty for a
    /// carrier.
    pub composes_over: *const AbiStr,
    /// How many.
    pub composes_over_len: usize,
    /// Each claimed scheme's row: row `i` describes the Statement's `claims[i]`, the ONE place the
    /// scheme names are stated (signed, and byte-compared at admit).
    pub claim_rows: *const Claim,
    /// How many (at least one; exactly the Statement's `claims_len`).
    pub claim_rows_len: usize,
    /// The claims a connection may upgrade to.
    pub upgrades_to: *const AbiStr,
    /// How many.
    pub upgrades_to_len: usize,
    /// The handoff's source claim (absent = no handoff).
    pub handoff_from: AbiStr,
    /// The handoff's target claim.
    pub handoff_to: AbiStr,
    /// The fact that binds the handoff.
    pub handoff_binding_fact: AbiStr,
    /// The frame kind that triggers the handshake (absent = none).
    pub handshake_frame_kind: AbiStr,
    /// The status table.
    pub status_rows: *const StatusRow,
    /// How many.
    pub status_rows_len: usize,
    /// The operator settings it reads.
    pub settings: *const SettingDecl,
    /// How many.
    pub settings_len: usize,
    /// The fault table (appended: a tail that predates it reads NULL/`0`, no fault table).
    pub fault_rows: *const FaultRow,
    /// How many.
    pub fault_rows_len: usize,
    /// The frame-piece size as the plugin was built: the stride it writes its frame pieces
    /// at. The loader refuses a transport whose number is not the host's (a tail that predates the
    /// word states `0`), naming the rebuild.
    pub frame_piece_size: u32,
    /// Alignment padding.
    pub _reserved: u32,
}

/// Bounded status namespace declarations, including opening numbering.
pub mod status;
