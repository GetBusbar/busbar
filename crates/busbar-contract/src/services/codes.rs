// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host-service numbers and inspection shapes core's seams speak.
//!
//! These names are core's own. The span, destination-verdict, work, signed-document,
//! disk, unit and refusal numbers and shapes are defined here, moved out of the old
//! plugin interface folder `abi/` (`abi::host::service`); the legacy service codes, moved with
//! them into the private `legacy` file, are named through [`service`]. Nothing here is part of the plugin interface.
//!
//! The inspection shapes ([`InspectionQuery`], [`InspectionObservation`] and their kin) moved here
//! from `abi::sdk::inspection_wire` (and its alias `abi::mechanism::inspection`): opt-in, read-only
//! host facts through the existing main-call extensions. These are Rust

use crate::records::size_limits::Span;

mod legacy;

/// One named range of a result's bytes: a key and a value, each a [`Span`] into the bytes
/// written, or absent (`offset` = [`SPAN_ABSENT`](crate::records::size_limits::SPAN_ABSENT), `len` = `0`).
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
pub const DEST_RESOLVE: u32 = busbar_plugin_sdk::plane::JUDGE_RESOLVE;
/// [`DestJudgeIn::flags`]: refuse every private address (and loopback name) under this judgement,
pub const DEST_REFUSE_PRIVATE: u32 = busbar_plugin_sdk::plane::JUDGE_REFUSE_PRIVATE;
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
pub const DEST_ALLOWED: u64 = busbar_plugin_sdk::plane::DEST_ALLOWED as u64;
/// `dest.judge` verdict: not an admitted scheme.
pub const DEST_SCHEME: u64 = busbar_plugin_sdk::plane::DEST_SCHEME as u64;
/// `dest.judge` verdict: no usable host.
pub const DEST_NO_HOST: u64 = busbar_plugin_sdk::plane::DEST_NO_HOST as u64;
/// `dest.judge` verdict: a cloud metadata host, by name, address or list.
pub const DEST_METADATA: u64 = busbar_plugin_sdk::plane::DEST_METADATA as u64;
/// `dest.judge` verdict: an alternate spelling of an address.
pub const DEST_OBFUSCATED: u64 = busbar_plugin_sdk::plane::DEST_OBFUSCATED as u64;
/// `dest.judge` verdict: an internal host the class does not admit.
pub const DEST_INTERNAL: u64 = busbar_plugin_sdk::plane::DEST_INTERNAL as u64;
/// `dest.judge` verdict: plaintext the class does not admit.
pub const DEST_PLAINTEXT: u64 = busbar_plugin_sdk::plane::DEST_PLAINTEXT as u64;
/// `dest.judge` verdict: the name did not resolve.
pub const DEST_UNRESOLVABLE: u64 = busbar_plugin_sdk::plane::DEST_UNRESOLVABLE as u64;
/// `dest.judge` verdict: the name resolved to nothing.
pub const DEST_NO_ADDRESSES: u64 = busbar_plugin_sdk::plane::DEST_NO_ADDRESSES as u64;

/// The most bytes a work handle's record carries (the body lives in the plugin's own records; the
pub const MAX_WORK_RECORD: usize = 256;

/// `work.find`'s state byte: the handle is live.
pub const WORK_LIVE: u8 = busbar_plugin_sdk::plane::WORK_LIVE as u8;
/// `work.find`'s state byte: the handle is settled.
pub const WORK_SETTLED: u8 = busbar_plugin_sdk::plane::WORK_SETTLED as u8;

/// No retained work in the calling instance's namespace; never settlement proof.
pub const WORK_STATUS_ABSENT: u64 = 0;
/// The owned work is live.
pub const WORK_STATUS_LIVE: u64 = 1;
/// The owned work has a confirmed durable settlement.
pub const WORK_STATUS_SETTLED: u64 = 2;
/// A settlement write is in flight and not yet confirmed.
pub const WORK_STATUS_SETTLING: u64 = 3;

/// `trust.verify` verdict: a signature verified against the root key.
pub const SIGNED_VERIFIED: u64 = busbar_plugin_sdk::plane::SIGNED_VERIFIED as u64;
/// `trust.verify` verdict: the document carries no signature.
pub const SIGNED_NONE: u64 = busbar_plugin_sdk::plane::SIGNED_NONE as u64;
/// `trust.verify` verdict: more signatures than one document needs.
pub const SIGNED_TOO_MANY: u64 = busbar_plugin_sdk::plane::SIGNED_TOO_MANY as u64;
/// `trust.verify` verdict: a protected header that is not an encoded object.
pub const SIGNED_MALFORMED_HEADER: u64 = busbar_plugin_sdk::plane::SIGNED_MALFORMED_HEADER as u64;
/// `trust.verify` verdict: a header algorithm other than the root key's; the bytes name it.
pub const SIGNED_ALGORITHM: u64 = busbar_plugin_sdk::plane::SIGNED_ALGORITHM as u64;
/// `trust.verify` verdict: a critical header member this verifier does not implement, named.
pub const SIGNED_CRITICAL: u64 = busbar_plugin_sdk::plane::SIGNED_CRITICAL as u64;
/// `trust.verify` verdict: a signature that is not one encoded signature of the key's size.
pub const SIGNED_MALFORMED_SIGNATURE: u64 =
    busbar_plugin_sdk::plane::SIGNED_MALFORMED_SIGNATURE as u64;
/// `trust.verify` verdict: well-formed, and no signature is the root key's.
pub const SIGNED_NOT_BY_ROOT: u64 = busbar_plugin_sdk::plane::SIGNED_NOT_BY_ROOT as u64;
/// `trust.verify` verdict: the declared root key is not a key this verifier reads.
pub const SIGNED_MALFORMED_ROOT: u64 = busbar_plugin_sdk::plane::SIGNED_MALFORMED_ROOT as u64;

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

/// The export kind's disk-lane fault numbers (IF 12.21): the numbers a file-writing export plugin declares for
/// the faults the host's disk lane reports, and the numbers core looks up in that plugin's declared errors.
pub const DISK_FAULT_APPEND: u16 = 7073;
/// See [`DISK_FAULT_APPEND`]: the file could not be opened for the append.
pub const DISK_FAULT_OPEN: u16 = 7074;
/// See [`DISK_FAULT_APPEND`]: dropping the oldest archive failed.
pub const DISK_FAULT_RETENTION: u16 = 7075;
/// See [`DISK_FAULT_APPEND`]: shifting an archive up one slot failed.
pub const DISK_FAULT_SHIFT: u16 = 7076;
/// See [`DISK_FAULT_APPEND`]: renaming the live file to its first archive failed.
pub const DISK_FAULT_RENAME: u16 = 7077;

/// [`HeadView::scheme`]: not declared. Refused off the peer point; never read as plain.
pub const SCHEME_UNDECLARED: u8 = 0;

/// [`UnitRefuseIn::cause`]: an auth call answered stop.
pub const REFUSE_STOPPED: u32 = 4;
/// [`UnitRefuseIn::cause`]: `unit.hand_in` answered stop.
pub const REFUSE_CHECK_FAILED: u32 = 5;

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
/// service codes moved out of `abi::host::service` (`legacy`), as one path for the host's callers.
pub mod service {
    pub use super::legacy::*;
    pub use super::{
        ItemSpan, DEST_ALLOWED, DEST_EXPLAIN, DEST_INTERNAL, DEST_METADATA, DEST_NO_ADDRESSES,
        DEST_NO_HOST, DEST_OBFUSCATED, DEST_PLAINTEXT, DEST_PLAINTEXT_INTENT, DEST_REFUSE_PRIVATE,
        DEST_RESOLVE, DEST_SCHEME, DEST_UNRESOLVABLE, DISK_APPEND_FAILED, DISK_OPEN_FAILED,
        DISK_RENAME_FAILED, DISK_RETENTION_FAILED, DISK_SHIFT_FAILED, MAX_SPANS, MAX_WORK_RECORD,
        REFUSE_CHECK_FAILED, REFUSE_STOPPED, SCHEME_UNDECLARED, SIGNED_ALGORITHM, SIGNED_CRITICAL,
        SIGNED_MALFORMED_HEADER, SIGNED_MALFORMED_ROOT, SIGNED_MALFORMED_SIGNATURE, SIGNED_NONE,
        SIGNED_NOT_BY_ROOT, SIGNED_TOO_MANY, SIGNED_VERIFIED, WORK_LIVE, WORK_SETTLED,
        WORK_STATUS_ABSENT, WORK_STATUS_LIVE, WORK_STATUS_SETTLED, WORK_STATUS_SETTLING,
    };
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
    Work {
        /// The work reference the host minted.
        reference: Vec<u8>,
    },
    /// Liveness of known opaque carrier IDs, in order; IDs are nonzero and unique.
    CarrierSessions {
        /// The opaque carrier IDs, in order.
        sessions: Vec<u64>,
    },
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
    /// The answer to [`InspectionQuery::Work`].
    Work(WorkObservation),
    /// The answer to [`InspectionQuery::CarrierSessions`], in query order.
    CarrierSessions(Vec<SessionObservation>),
}

/// The optional host provider's synchronous read-only answer.
pub type InspectionResult = Result<InspectionObservation, InspectionError>;
