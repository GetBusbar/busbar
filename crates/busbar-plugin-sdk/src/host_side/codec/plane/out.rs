// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Borrowed plane answer items (`PlaneOut`), fact values (`FactRef`), and ledger usage class metadata.

use super::RunUsage;
use crate::records::Records;
use crate::slab::known_header;

#[derive(Clone, Copy, Debug)]
pub enum FactRef<'o> {
    U(u64),
    Text(&'o str),
}

/// Declared plane ledger unit (`D_LEDGER`) with optional operator-configured per-request expectation.
#[derive(Clone, Debug, PartialEq)]
pub struct UsageClass {
    pub class: Box<str>,
    pub expected_units: Option<f64>,
}

/// Borrowed plane answer item decoded from the call's output buffer.
pub enum PlaneOut<'o> {
    Respond {
        status: u16,
    },
    Header(&'o str, &'o [u8]),
    /// A `Header` with the nonzero `slab::known_header` id its slab's validation matched to the name, for a host that
    /// asked for it (`Declaration::with_known_headers`). [`Self::header`] reads either.
    KnownHeader(u16, &'o str, &'o [u8]),
    Body(&'o [u8]),
    /// Client response body is byte-identical to the upstream body slice handed to `piece`.
    BodyUnchanged,
    Msg {
        flags: u32,
        bytes: &'o [u8],
    },
    End,
    /// Marks subsequent `Header` items up to `End` as client trailers.
    Trailers,
    Forward {
        stream: bool,
    },
    Want(u32, FactRef<'o>),
    UpCarrier {
        carrier: u32,
        outbound: u32,
    },
    /// Far-end protocol word (`T_PROTOCOL`) for the preceding `CARRIER_DEFAULT` exchange.
    UpProtocol(&'o str),
    /// Factual echo of the host-selected descriptor; never an execution admission.
    ResourceEcho(crate::resource_admission::DescriptorEcho<'o>),
    UpMethod(&'o str),
    UpPath(&'o str),
    /// Marks the preceding `UpPath` as origin-relative against the member's origin.
    UpOriginPath,
    UpScope(&'o str),
    UpBody(&'o [u8]),
    /// Upstream exchange 0 request body is byte-identical to the client request body.
    UpBodyUnchanged,
    UpMsg {
        flags: u32,
        bytes: &'o [u8],
    },
    UpEnd,
    UpCut,
    /// Keeps exchange 0's request body open until `UpEnd`.
    UpOpen,
    /// Opens upstream exchange `exchange >= 1`.
    UpNew {
        exchange: u32,
        carrier: u32,
        outbound: u32,
    },
    ExMsg {
        exchange: u32,
        flags: u32,
        stream: u64,
        bytes: &'o [u8],
    },
    Fact(u32, FactRef<'o>),
    Conversation(&'o [u8]),
    /// Declared hook projection field (`PROJECT_FIELD`).
    ProjectField(&'o str, &'o str),
    /// Request content document of the plane's declared `D_CONTENT_TYPE`.
    Content {
        content_type: &'o str,
        bytes: &'o [u8],
    },
    /// Output document of the plane's declared `D_OUTPUT_CONTENT_TYPE`.
    Output {
        content_type: &'o str,
        bytes: &'o [u8],
    },
    /// Fail-closed marker that client output contains content not represented by `Output`.
    OutputUnread,
    /// Cumulative running ledger total in millionths of a unit (latest wins).
    Ledger {
        thing: &'o str,
        total_micros: u64,
    },
    /// Ledger unread marker (`ledger::LU_*`).
    LedgerUnread {
        reason: u8,
    },
    /// Attempt outcome (`ATTEMPT`; `reason` is operator-only).
    Attempt {
        verdict: u32,
        class: u32,
        retry_after_s: u64,
        reason: &'o str,
    },
    /// Audit entry recorded under the request's verified principal.
    Audit {
        verdict: u32,
        action: &'o str,
        resource: &'o str,
    },
    /// Attributes this answer's non-fee ledger rows to the work run identified by `RunUsage`.
    RunUsage(RunUsage<'o>),
    Lookup {
        flags: u32,
        limit: u32,
        key: &'o [u8],
    },
    Store {
        flags: u32,
        ttl_s: u64,
        key: &'o [u8],
        value: &'o [u8],
    },
    Delete {
        flags: u32,
        key: &'o [u8],
    },
    Entitle {
        check: u32,
        grant: &'o str,
    },
    /// Egress judgment intent (`JUDGE`; the decoder refuses the operator-infrastructure class and an unknown class or flag).
    Judge {
        check: u32,
        class: u32,
        flags: u32,
        dest: &'o str,
    },
    Rendezvous {
        exchange: u32,
        flags: u32,
        description: &'o str,
    },
    /// Requests a resource-scoped credential sealed and stored by core (`I_ISSUE_FOR_RESOURCE`).
    IssueForResource {
        check: u32,
        flags: u32,
        ttl_s: u64,
        resource: &'o str,
        record: Option<&'o [u8]>,
    },
    /// Credential operation under the original caller's authority.
    Credential {
        check: u32,
        flags: u32,
        argument: &'o [u8],
    },
    /// Queries live health of one of this instance's member sets.
    MemberSetHealth {
        check: u32,
        set: &'o str,
    },
    /// Addressed push intent (`H_METHOD`, `PUSH_URL`, `PAIR*`, `BODY`).
    Push {
        ttl_s: u64,
        recs: Records<'o>,
    },
    /// Creates or deletes (`PT_DELETE`) a held push target for a task.
    PushTarget {
        check: u32,
        flags: u32,
        ttl_s: u64,
        recs: Records<'o>,
    },
    /// Held push intent referencing a registered target (`PUSH_REF`, `BODY`).
    PushHeld {
        ttl_s: u64,
        recs: Records<'o>,
    },
    WakeAt(u64),
    Detach {
        ttl_s: u64,
        flags: u32,
        key: &'o [u8],
    },
    Signal {
        flags: u32,
        key: &'o [u8],
    },
    /// Server-issued handle for an anonymous caller (`1..=128` bytes).
    Handle(&'o str),
    Finish,
    /// Terminal single-ask marker: all final records emitted and session slot retired inside this call.
    FinishClosed,
    /// Atomic record commit operations (`REC_PRED*`, `REC_PUT*`, `REC_DEL*`).
    Commit {
        check: u32,
        ops: Records<'o>,
    },
    Sight {
        party: &'o str,
        flags: u32,
        catalog: Option<[u8; 32]>,
        manifest_doc: Option<&'o [u8]>,
        items: Records<'o>,
    },
    Trust {
        check: u32,
        op: u32,
        party: &'o str,
        item: Option<(&'o str, Option<[u8; 32]>)>,
    },
    /// `TRUST` with `TRUST_VERIFY` (decoded separately from query variants).
    TrustVerify {
        check: u32,
        party: &'o str,
        payload: &'o [u8],
        signatures: &'o [u8],
    },
    /// Channel registration (`head` is populated for `core_carrier::HTTP` held-request channels).
    Channel {
        exchange: u32,
        carrier: u32,
        flags: u32,
        framing: u32,
        key: &'o str,
        head: Records<'o>,
    },
    ChReady {
        exchange: u32,
        tail: &'o [u8],
    },
    /// `demux` routing result (`tail` holds broadcast key or outstanding fallback when flagged).
    Demux {
        slot: u64,
        flags: u32,
        tail: &'o [u8],
    },
    Emit {
        carrier: u64,
        bytes: &'o [u8],
    },
    /// Work lifecycle intent (`OPEN` carries `target` and `lifetime_s`; `FIND`/`SETTLE` carry `reference`).
    Work {
        check: u32,
        op: u32,
        target: Option<&'o str>,
        reference: Option<&'o str>,
        lifetime_s: Option<u32>,
    },
}

impl<'o> PlaneOut<'o> {
    /// A header item as `(known id, name, value)`; `None` for every other item. The id is the one validation matched,
    /// else it is looked up from the name here: a slab may leave the id of any name at `NONE`, `Authorization` and
    /// `Content-Length` included, so a zero says nothing about the name.
    #[inline]
    pub fn header(&self) -> Option<(u16, &'o str, &'o [u8])> {
        match *self {
            Self::KnownHeader(id, name, value) if id != known_header::NONE => {
                Some((id, name, value))
            }
            Self::Header(name, value) | Self::KnownHeader(_, name, value) => {
                Some((known_header::from_str(name), name, value))
            }
            _ => None,
        }
    }
}
