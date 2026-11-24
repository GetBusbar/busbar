// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST SERVICES (`BUSBAR-1.6.0.md` THE DESIGN, host services): the answer codes, spans and handles
//! of the host services a plugin calls beyond the connector, each named by its dotted service name.

/// The number of each host service.
pub mod op {
    /// `trust.decide`.
    pub const TRUST_DECIDE: u32 = 25;
}

/// `value` of `records.secret`: not live, or no such credential.
pub const SECRET_NOT_LIVE: u64 = 0;
/// `value` of `records.secret`: the credential is live.
pub const SECRET_LIVE: u64 = 1;

/// `value` of `records.get`: no such record.
pub const ABSENT: u64 = 0;
/// `value` of `records.get`: the record is in span `0`.
pub const FOUND: u64 = 1;
/// `value` of `records.claim`: this call made the claim.
pub const CLAIM_WON: u64 = 1;
/// `value` of `records.claim`: the key was already claimed.
pub const CLAIM_TAKEN: u64 = 2;
/// `value` of ANY service's REFUSED answer: the host backs the service for no caller here, so it is
/// read as UNSERVED, exactly as an absent slot (the `records.*` services on a deployment with no
/// store bound). Every other REFUSED `value` is a refusal, and an older host's REFUSED (`0`) stays
/// one: the reading only ever narrows to "unserved" on the host's word, never by default. A host
/// answers it only once the caller's own standing (admission, declared kind, a well-formed `in`) is
/// judged, so a misconfigured caller is REFUSED, never UNSERVED.
pub const REFUSED_UNSERVED: u64 = u64::MAX;

/// The length of a work handle's reference, in hex digits: 128 bits.
pub const WORK_REFERENCE_LEN: usize = 32;

/// `trust.sight` verdict: never seen before.
pub const TRUST_NEW: u64 = 1;
/// `trust.sight` verdict: the pinned catalogue.
pub const TRUST_SAME: u64 = 2;
/// `trust.sight` verdict: the catalogue moved from its pin.
pub const TRUST_DRIFTED: u64 = 3;
/// `trust.sight` verdict: the counterparty is quarantined.
pub const TRUST_QUARANTINED: u64 = 4;

/// THE ONE TRUST VOCABULARY (`trust.serves`'s value, and `abi::plane::RefusalIn::trust`): it serves.
pub const DISTRUST_NONE: u64 = 0;
/// The instance declares no such counterparty.
pub const DISTRUST_UNKNOWN: u64 = 1;
/// The counterparty was never sighted: nothing is pinned to judge by.
pub const DISTRUST_UNSIGHTED: u64 = 2;
/// The counterparty is quarantined: its last sighting drifted from its pin.
pub const DISTRUST_QUARANTINED: u64 = 3;
/// The item is known (sighted) and was never approved: a known item ungranted (a 403's case).
pub const DISTRUST_NOT_APPROVED: u64 = 4;
/// The item is offered at another digest than the one approved (or at none).
pub const DISTRUST_CHANGED: u64 = 5;
/// The item was never sighted at this counterparty: an unknown item (a 404's case).
pub const DISTRUST_UNKNOWN_ITEM: u64 = 6;

/// `trust.state`'s value: sighted (or declared) and never approved, or revoked: refused.
pub const KEY_NEW: u64 = 1;
/// `trust.state`'s value: approved, and its last sighting is what was approved.
pub const KEY_SAME: u64 = 2;
/// `trust.state`'s value: approved, and its last sighting moved from it: refused until re-approved.
pub const KEY_DRIFTED: u64 = 3;
/// `trust.state`'s value: quarantined: refused until re-approved (or its pin is seen again).
pub const KEY_QUARANTINED: u64 = 4;
/// `trust.state`'s value: approved, and not sighted since.
pub const KEY_APPROVED: u64 = 5;

/// Failed snapshot reads with this value mean the recorder is not installed yet.
/// Other Failed outcomes retain their failure meaning.
pub const SNAPSHOT_NOT_READY_VALUE: u64 = 1;

/// `ticket.take`: the unit was admitted by a key, not a ticket; nothing is written.
pub const TICKET_NONE: u64 = 0;
/// `ticket.take`: the record of the ticket that admitted the unit, written once.
pub const TICKET_TAKEN: u64 = 1;

/// A REFUSED `ticket.mint`'s code: no ticket is minted, for a reason the reason text gives.
pub const TICKET_REFUSED_OTHER: u32 = 0;
/// A REFUSED `ticket.mint`'s code: the principal's key holds its maximum of unredeemed tickets.
pub const KEY_SATURATED: u32 = 1;
/// A REFUSED `ticket.mint`'s code: this node holds its maximum of unredeemed tickets.
pub const NODE_SATURATED: u32 = 2;

/// A REFUSED `ticket.mint`'s `ServiceOut::value`: its refusal `code` ([`TICKET_REFUSED_OTHER`],
/// [`KEY_SATURATED`], [`NODE_SATURATED`]) in the high 32 bits, and the seconds after which a retry
/// may find a free slot (`0` = none stated) in the low 32. [`TicketRefused::of`] reads it back.
#[must_use]
pub const fn ticket_refused(code: u32, retry_after_secs: u32) -> u64 {
    ((code as u64) << 32) | retry_after_secs as u64
}

/// A REFUSED `ticket.mint`'s value, read back ([`ticket_refused`]'s inverse).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketRefused {
    /// The refusal code: [`TICKET_REFUSED_OTHER`], [`KEY_SATURATED`] or [`NODE_SATURATED`].
    pub code: u32,
    /// The seconds after which a retry may find a free slot; `0` = none stated.
    pub retry_after_secs: u32,
}

impl TicketRefused {
    /// The refusal `value` carries.
    #[must_use]
    pub const fn of(value: u64) -> Self {
        Self {
            code: (value >> 32) as u32,
            retry_after_secs: value as u32,
        }
    }
}
