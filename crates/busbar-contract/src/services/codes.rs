// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host-service numbers and inspection shapes core's seams speak.
//!
//! These names are core's own. The span, destination-verdict, work, signed-document, snapshot,
//! disk, unit, refusal and outbound numbers and shapes are defined here, moved out of the old
//! plugin interface folder `abi/` (`abi::host::service`); the legacy service codes still defined
//! there are named through [`service`]. Nothing here is part of the plugin interface.
//!
//! The inspection shapes ([`InspectionQuery`], [`InspectionObservation`] and their kin) moved here
//! from `abi::sdk::inspection_wire` (and its alias `abi::mechanism::inspection`): opt-in, read-only
//! host facts through the existing main-call extensions. These are Rust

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

/// [`UnitRefuseIn::cause`]: an auth call answered stop.
pub const REFUSE_STOPPED: u32 = 4;
/// [`UnitRefuseIn::cause`]: `unit.hand_in` answered stop.
pub const REFUSE_CHECK_FAILED: u32 = 5;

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

/// THE TICKET (moved out of the old plugin interface folder `abi/`, `abi::mechanism::ticket`): how a
/// host names the request or stream a call belongs to.
///
/// A ticket: `(slot, generation)`. UNIQUE PER INSTANCE across all workers, so a plugin may key its
/// per-ticket state by the whole `Ticket`. The encoding of `slot` is HOST-PRIVATE (a host may pack a
/// worker and an index into it); a plugin never decodes it.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ticket {
    /// The slot in the owning worker's ticket slab.
    pub slot: u32,
    /// The slot's generation; `0` is never minted.
    pub generation: u32,
}

impl Ticket {
    /// No ticket: the call may not pend.
    pub const NONE: Ticket = Ticket {
        slot: 0,
        generation: 0,
    };

    /// Whether this is [`Ticket::NONE`].
    #[must_use]
    pub const fn is_none(self) -> bool {
        self.generation == 0
    }
}

/// The host-service numbers under their old module name: the ones defined above and the legacy
/// service codes still defined in `abi::host::service`, as one path for the host's callers.
pub mod service {
    pub use super::{
        ItemSpan, UnitRef, DEST_ALLOWED, DEST_EXPLAIN, DEST_INTERNAL, DEST_METADATA,
        DEST_NO_ADDRESSES, DEST_NO_HOST, DEST_OBFUSCATED, DEST_PLAINTEXT, DEST_PLAINTEXT_INTENT,
        DEST_REFUSE_PRIVATE, DEST_RESOLVE, DEST_SCHEME, DEST_UNRESOLVABLE, DISK_APPEND_FAILED,
        DISK_OPEN_FAILED, DISK_RENAME_FAILED, DISK_RETENTION_FAILED, DISK_SHIFT_FAILED, MAX_SPANS,
        MAX_WORK_RECORD, OUTBOUND_BIND, OUTBOUND_PREPARE, OUTBOUND_PUBLISH, OUTBOUND_PUBLISH_BODY,
        OUTBOUND_REVOKE, REFUSE_CHECK_FAILED, REFUSE_STOPPED, SCHEME_UNDECLARED, SIGNED_ALGORITHM,
        SIGNED_CRITICAL, SIGNED_MALFORMED_HEADER, SIGNED_MALFORMED_ROOT,
        SIGNED_MALFORMED_SIGNATURE, SIGNED_NONE, SIGNED_NOT_BY_ROOT, SIGNED_TOO_MANY,
        SIGNED_VERIFIED, SNAPSHOT_SCOPE_HOOKS, SNAPSHOT_SCOPE_WHOLE, WORK_LIVE, WORK_SETTLED,
        WORK_STATUS_ABSENT, WORK_STATUS_LIVE, WORK_STATUS_SETTLED, WORK_STATUS_SETTLING,
    };
    pub use crate::abi::host::service::*;
}

/// An inspection refusal or an invalid local/wire exchange. Unknown is never unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectionError {
    /// This host does not serve the negotiated inspection feature.
    Unsupported,
    /// The admitted caller has no such current work-book entry.
    NotFound,
    /// The host refused the caller's authority for the requested fact.
    Refused,
    /// The request, value, or byte budget is invalid.
    Invalid,
    /// A receipt did not name the current full request and result epoch.
    Correlation,
    /// A negotiated resumed crossing carried no receipt.
    MissingReceipt,
    /// Another query already owns this crossing or inspection state.
    Busy,
    /// Inspection requires a real ticket and nonzero result epoch.
    Unticketed,
}

impl std::fmt::Display for InspectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "host inspection unsupported",
            Self::NotFound => "host inspection work not found",
            Self::Refused => "host inspection refused",
            Self::Invalid => "invalid host inspection",
            Self::Correlation => "host inspection correlation mismatch",
            Self::MissingReceipt => "host inspection receipt missing",
            Self::Busy => "host inspection already pending",
            Self::Unticketed => "host inspection requires a ticket",
        })
    }
}
impl std::error::Error for InspectionError {}

/// The only two generic host facts negotiated by version one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectionQuery {
    /// Current admitted work already present in the host's work book. Does not import storage.
    Work { reference: Vec<u8> },
    /// Liveness of known opaque carrier IDs, in order; IDs are nonzero and unique.
    CarrierSessions { sessions: Vec<u64> },
}

/// Host work lifetime facts at one observation, all in integer milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkObservation {
    /// Host wall clock when these facts were read.
    pub observed_ms: u64,
    /// The host's actual work creation time.
    pub opened_ms: u64,
    /// The current instance policy's terminal retention duration.
    pub retain_ms: u64,
    /// Actual terminal settlement time. None means live: an expiry is not established.
    pub settled_ms: Option<u64>,
}

/// One known carrier's liveness, scoped to the admitted calling instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionObservation {
    /// The opaque ID supplied in the query.
    pub session: u64,
    /// Whether that caller still owns a live carrier with this ID.
    pub live: bool,
}

/// A copied observation; no borrowed plugin or host memory escapes the crossing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectionObservation {
    Work(WorkObservation),
    CarrierSessions(Vec<SessionObservation>),
}

/// The optional host provider's synchronous read-only answer.
pub type InspectionResult = Result<InspectionObservation, InspectionError>;

#[cfg(test)]
mod handle_debug_tests {
    use super::UnitRef;

    #[test]
    fn handles_format_only_the_identifier() {
        let unit = UnitRef { id: 12, mac: 345 };
        assert_eq!(format!("{unit:?}"), "UnitRef { id: 12, .. }");
    }
}
