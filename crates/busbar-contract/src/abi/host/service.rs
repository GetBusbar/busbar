// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST SERVICES (`BUSBAR-1.6.0.md` THE DESIGN, host services): the answer codes, spans and handles
//! of the host services a plugin calls beyond the connector, each named by its dotted service name.

use crate::abi::mechanism::call::Span;

/// One named range of a result's bytes: a key and a value, each a [`Span`] into the bytes
/// written, or absent (`offset` = [`SPAN_ABSENT`](crate::abi::mechanism::check::SPAN_ABSENT), `len` = `0`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemSpan {
    /// The key.
    pub key: Span,
    /// The value.
    pub value: Span,
}

impl ItemSpan {
    /// THE EMPTY DECLARATION: every field zero (NULL lists, empty strings, no flags). A plugin
    pub const ZERO: Self = Self {
        key: Span::ZERO,
        value: Span::ZERO,
    };
}

/// The most spans one result may carry.
pub const MAX_SPANS: u64 = 1024;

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

/// [`DestJudgeIn::flags`]: resolve a name and judge every address it answers, and write the
pub const DEST_RESOLVE: u32 = 1;
/// [`DestJudgeIn::flags`]: refuse every private address (and loopback name) under this judgement,
pub const DEST_REFUSE_PRIVATE: u32 = 2;
/// [`DestJudgeIn::flags`], with [`DEST_RESOLVE`]: on a refusal an address or the resolution
pub const DEST_EXPLAIN: u32 = 4;
/// [`DestJudgeIn::flags`] (appended in 1.6.0): judge only THE PLAINTEXT RULE for `dest`, the
/// destination a plugin is about to reach WITHOUT TLS (a database URL with
/// TLS disabled, a cache URL, a directory URL without StartTLS): [`DEST_ALLOWED`] only
/// when an exact `advanced.tls.destinations` entry admits plaintext to that host or IP (no loopback
/// address or name is exempt), else [`DEST_PLAINTEXT`]. The class and the other flags are not read; the
/// destination itself is judged again at the dial. A plugin refuses its setting on
/// [`DEST_PLAINTEXT`] (a dial that went ahead would be refused, BUSBAR-5051 verdict `plaintext`).
/// A host from before this flag answers FAULT (an unknown flag bit), so a plugin that needs the
/// answer pins a core that has it.
pub const DEST_PLAINTEXT_INTENT: u32 = 8;

/// `dest.judge` verdict: admissible.
pub const DEST_ALLOWED: u64 = 0;
/// `dest.judge` verdict: not an admitted scheme.
pub const DEST_SCHEME: u64 = 1;
/// `dest.judge` verdict: no usable host.
pub const DEST_NO_HOST: u64 = 2;
/// `dest.judge` verdict: a cloud metadata host, by name, address or list.
pub const DEST_METADATA: u64 = 3;
/// `dest.judge` verdict: an alternate spelling of an address.
pub const DEST_OBFUSCATED: u64 = 4;
/// `dest.judge` verdict: an internal host the class does not admit.
pub const DEST_INTERNAL: u64 = 5;
/// `dest.judge` verdict: plaintext the class does not admit.
pub const DEST_PLAINTEXT: u64 = 6;
/// `dest.judge` verdict: the name did not resolve.
pub const DEST_UNRESOLVABLE: u64 = 7;
/// `dest.judge` verdict: the name resolved to nothing.
pub const DEST_NO_ADDRESSES: u64 = 8;

/// The length of a work handle's reference, in hex digits: 128 bits.
pub const WORK_REFERENCE_LEN: usize = 32;

/// The most bytes a work handle's record carries (the body lives in the plugin's own records; the
pub const MAX_WORK_RECORD: usize = 256;

/// `work.find`'s state byte: the handle is live.
pub const WORK_LIVE: u8 = 1;
/// `work.find`'s state byte: the handle is settled.
pub const WORK_SETTLED: u8 = 2;

/// No retained work in the calling instance's namespace; never settlement proof.
pub const WORK_STATUS_ABSENT: u64 = 0;
/// The owned work is live.
pub const WORK_STATUS_LIVE: u64 = 1;
/// The owned work has a confirmed durable settlement.
pub const WORK_STATUS_SETTLED: u64 = 2;
/// A settlement write is in flight and not yet confirmed.
pub const WORK_STATUS_SETTLING: u64 = 3;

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

/// `trust.decide`'s verdict: the key serves.
pub const TRUST_DECIDED_SERVING: u64 = 1;
/// `trust.decide`'s verdict: the key is not approved (new, or revoked): refused.
pub const TRUST_DECIDED_PENDING: u64 = 2;
/// `trust.decide`'s verdict: the key's sighting moved from its approval: refused until re-approved.
pub const TRUST_DECIDED_QUARANTINED: u64 = 3;
/// `trust.decide` refused: the key was never sighted at anything to approve.
pub const UNDECIDED_UNPINNED: u64 = 4;
/// `trust.decide` refused: the fingerprint the caller expects is not the key's current sighting.
pub const UNDECIDED_STALE: u64 = 5;
/// `trust.decide` refused: the calling instance has no such key.
pub const UNDECIDED_UNKNOWN: u64 = 6;
/// `trust.decide` refused: the counterparty declares no authenticity root; nothing at it is
pub const UNDECIDED_ROOTLESS: u64 = 7;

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

/// `trust.verify` verdict: a signature verified against the root key.
pub const SIGNED_VERIFIED: u64 = 0;
/// `trust.verify` verdict: the document carries no signature.
pub const SIGNED_NONE: u64 = 1;
/// `trust.verify` verdict: more signatures than one document needs.
pub const SIGNED_TOO_MANY: u64 = 2;
/// `trust.verify` verdict: a protected header that is not an encoded object.
pub const SIGNED_MALFORMED_HEADER: u64 = 3;
/// `trust.verify` verdict: a header algorithm other than the root key's; the bytes name it.
pub const SIGNED_ALGORITHM: u64 = 4;
/// `trust.verify` verdict: a critical header member this verifier does not implement, named.
pub const SIGNED_CRITICAL: u64 = 5;
/// `trust.verify` verdict: a signature that is not one encoded signature of the key's size.
pub const SIGNED_MALFORMED_SIGNATURE: u64 = 6;
/// `trust.verify` verdict: well-formed, and no signature is the root key's.
pub const SIGNED_NOT_BY_ROOT: u64 = 7;
/// `trust.verify` verdict: the declared root key is not a key this verifier reads.
pub const SIGNED_MALFORMED_ROOT: u64 = 8;

/// The most bytes one `random.fill` answers.
pub const MAX_RANDOM_FILL: u64 = 1024;

/// Failed snapshot reads with this value mean the recorder is not installed yet.
/// Other Failed outcomes retain their failure meaning.
pub const SNAPSHOT_NOT_READY_VALUE: u64 = 1;

/// [`SnapshotReadIn::scope`]: the host recorder's WHOLE snapshot, in its order (kind, then name),
pub const SNAPSHOT_SCOPE_WHOLE: u32 = 0;
/// [`SnapshotReadIn::scope`]: the families the configured hooks REPORT (each hook's own metrics,
pub const SNAPSHOT_SCOPE_HOOKS: u32 = 1;

/// [`DiskWritten::faults`]: dropping the oldest archive failed (the archive series may exceed the
pub const DISK_RETENTION_FAILED: u8 = 1;
/// [`DiskWritten::faults`]: shifting an archive up one slot failed (it was left in place).
pub const DISK_SHIFT_FAILED: u8 = 2;
/// [`DiskWritten::faults`]: renaming the live file to its first archive failed (the append went to
pub const DISK_RENAME_FAILED: u8 = 4;
/// A FAILED `disk.append`'s `ServiceOut::value`: the file could not be opened for the append.
pub const DISK_OPEN_FAILED: u64 = 1;
/// A FAILED `disk.append`'s `ServiceOut::value`: the file opened, and writing the bytes failed.
pub const DISK_APPEND_FAILED: u64 = 2;

/// One request's unit, as the kernel binds it at the ABI (#74): minted on the request's first
/// crossing, verified on every later one.
///
/// The kernel mints it on the request's first `auth.call` (or at `unit.hand_in` for a
/// line whose auth is `none`), before any verdict, and the transport hands it back on every later
/// crossing of that request. `mac` is the kernel's keyed MAC over (the request's own kernel secret,
/// generation, owner, line, `id`): a unit replayed from another request, presented by another owner
/// or for another line is REFUSED. All zero ([`UnitRef::NONE`]) = no unit yet.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnitRef {
    /// The unit.
    pub id: u64,
    /// The kernel's MAC over (request secret, generation, owner, line, `id`).
    pub mac: u64,
}

impl std::fmt::Debug for UnitRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnitRef")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl UnitRef {
    /// No unit yet.
    pub const NONE: Self = Self { id: 0, mac: 0 };

    /// Whether this names no unit.
    #[must_use]
    pub const fn is_none(self) -> bool {
        self.id == 0
    }
}

/// [`HeadView::scheme`]: not declared. Refused off the peer point; never read as plain.
pub const SCHEME_UNDECLARED: u8 = 0;

/// [`AuthAnswer::flow`]: the transport carries on with the request.
pub const FLOW_CONTINUE: u32 = 0;
/// [`AuthAnswer::flow`]: the transport stops the request and asks `unit.refuse` for the answer.
pub const FLOW_STOP: u32 = 1;

/// [`UnitRefuseIn::cause`]: the request matched no line.
pub const REFUSE_NO_ROUTE: u32 = 1;
/// [`UnitRefuseIn::cause`]: a line's path and fields matched and no line admits the method.
pub const REFUSE_METHOD_MISS: u32 = 2;
/// [`UnitRefuseIn::cause`]: the body passed the line's `body_limit`, before any verdict.
pub const REFUSE_OVER_GATE: u32 = 3;
/// [`UnitRefuseIn::cause`]: an auth call answered [`FLOW_STOP`].
pub const REFUSE_STOPPED: u32 = 4;
/// [`UnitRefuseIn::cause`]: `unit.hand_in` answered [`FLOW_STOP`].
pub const REFUSE_CHECK_FAILED: u32 = 5;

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

/// Publish or replace host-held outbound credential custody.
pub const OUTBOUND_PUBLISH: u32 = 1;
/// Bind an existing custody revision to the serving unit.
pub const OUTBOUND_BIND: u32 = 2;
/// Revoke custody, including a revision-zero tombstone for an absent connection.
pub const OUTBOUND_REVOKE: u32 = 3;
/// Prepare a sealed request body for one governed dispatch by the serving unit.
pub const OUTBOUND_PREPARE: u32 = 4;
/// Publish a reusable sealed request body in host-held connection custody.
pub const OUTBOUND_PUBLISH_BODY: u32 = 5;

#[cfg(test)]
mod handle_debug_tests {
    use super::UnitRef;

    #[test]
    fn handles_format_only_the_identifier() {
        let unit = UnitRef { id: 12, mac: 345 };
        assert_eq!(format!("{unit:?}"), "UnitRef { id: 12, .. }");
    }
}
