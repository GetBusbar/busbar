// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the plane answer walk reads, as plain values borrowed from the answer: `PlaneOut` (one item per record,
//! in answer order, the LEDGER rows among them), `FactRef`, and a declared ledger thing. Moved here from
//! busbar-ports with the walk that builds them (one codec); busbar-ports names them under their old paths.

use super::RunUsage;
use crate::records::Records;

#[derive(Clone, Copy, Debug)]
pub enum FactRef<'o> {
    U(u64),
    Text(&'o str),
}

/// One ledger thing a plane declared (generic D_LEDGER, SDK rc.2), as core keeps it: its name and the
/// operator's expectation of it per request (`<plane>.expected_units.<thing>`; `None` = no expectation, so a
/// budget on it is settle-only and a hook sees no expected units). The plane states no expectation.
#[derive(Clone, Debug, PartialEq)]
pub struct UsageClass {
    pub class: Box<str>,
    pub expected_units: Option<f64>,
}

/// Borrowed output, decoded from the call's OutBuf; valid until the sink returns.
pub enum PlaneOut<'o> {
    Respond {
        status: u16,
    },
    Header(&'o str, &'o [u8]),
    Body(&'o [u8]),
    Msg {
        flags: u32,
        bytes: &'o [u8],
    },
    End,
    /// Round 8: TRAILERS. The `Header` items that follow it, up to `End`, are client trailer fields; K8's serving
    /// task passes them to the client `TransportSession` as one `emit(E_TRAILERS, PAIR*)` before E_END (HTTP/2
    /// trailers-only when no body preceded it; HTTP/1.1 chunked trailers only when the client sent `TE: trailers`,
    /// else dropped and counted `plane_trailers_dropped_total`).
    Trailers,
    Forward {
        stream: bool,
    },
    Want(u32, FactRef<'o>),
    UpCarrier {
        carrier: u32,
        outbound: u32,
    },
    /// 1.6 growth, T_PROTOCOL: the protocol word of the exchange the UpCarrier or UpNew right before it opened
    /// (that exchange's carrier is CARRIER_DEFAULT). Core picks the client transport whose D_PROTOCOL is the word.
    UpProtocol(&'o str),
    /// Factual echo of the host-selected descriptor; never an execution admission.
    ResourceEcho(crate::resource_admission::DescriptorEcho<'o>),
    UpMethod(&'o str),
    UpPath(&'o str),
    /// UP_ORIGIN_PATH (plane revision 2, the UP_ORIGIN_PATH ruling): the UpPath right before it is origin-relative,
    /// resolved against the member's own origin, never under its url. The loader hands it on only right after
    /// an UpPath of the one form (`crate::plane::origin_path_ok`).
    UpOriginPath,
    UpScope(&'o str),
    UpBody(&'o [u8]),
    UpMsg {
        flags: u32,
        bytes: &'o [u8],
    },
    UpEnd,
    UpCut,
    /// UP_OPEN: exchange 0's request body is opened and stays open until UP_END (A1 design 4.3).
    UpOpen,
    /// Starts exchange n (≥ 1); the UpMethod/UpPath/UpScope/Header/UpBody/UpEnd that follow belong to it.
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
    /// 1.6 growth, PROJECT_FIELD (`request` answer under RQ_PROJECT): one hook projection field, named by a key
    /// the plane declared (D_PROJECT_KEY), its text value.
    ProjectField(&'o str, &'o str),
    /// 1.6 growth, CONTENT (`request` answer under RQ_PROJECT): the plane's content document, of the type it
    /// declared (D_CONTENT_TYPE, `content_type`).
    Content {
        content_type: &'o str,
        bytes: &'o [u8],
    },
    /// OUTPUT-GATE, OUTPUT (request or piece answer of a unit whose request carried RQ_OUTPUT): the plane's
    /// output document, of the type it declared (D_OUTPUT_CONTENT_TYPE, `output_content_type`), stated once with
    /// client records or END of the answer, on every client-delivery path.
    Output {
        content_type: &'o str,
        bytes: &'o [u8],
    },
    /// OUTPUT-GATE, OUTPUT_UNREAD: the answer hands the client content its OUTPUT does not state (an image,
    /// audio, a block the plane does not describe). Core refuses the window it is in (fail closed).
    OutputUnread,
    /// LEDGER (generic, SDK rc.2): the session's total so far of `thing`, in millionths of a unit.
    /// The LATEST row of a thing stands (never added to the earlier ones).
    Ledger {
        thing: &'o str,
        total_micros: u64,
    },
    /// LEDGER_UNREAD (generic, SDK rc.2): this answer's ledger could not be read, for `reason`
    /// (`ledger::LU_UNREADABLE` or `LU_TRUNCATED`).
    LedgerUnread {
        reason: u8,
    },
    /// ATTEMPT: the outcome of the current attempt (or DECLINE from `upstream`). reason is operator-only.
    Attempt {
        verdict: u32,
        class: u32,
        retry_after_s: u64,
        reason: &'o str,
    },
    /// AUDIT: one row for the kernel audit chain, under the request's verified principal.
    Audit {
        verdict: u32,
        action: &'o str,
        resource: &'o str,
    },
    /// RUN_USAGE (RUN-ONCE, 1.6.0): the USAGE rows of this answer are the final usage of the run whose work
    /// reference is `run.run` (the WK_REF text core answered its WORK_OPEN with), not the stating request's.
    /// At most one per answer (a second is BadRecords); USAGE rows without it bill the request as before.
    /// Rows of the plane's declared fee-unit classes are the answering request's fee report and stay on it; only
    /// the other rows are the run's usage.
    /// An answer to an RQ_RECOVERY request states no fee-unit row (BadRecords).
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
    /// Round 16: JUDGE (§8.6). `dest` is the tail as UTF-8 (invalid UTF-8 is FAULT BadRecords, as every text
    /// tail). The adapter only decodes; K8's session task checks class ≤ 4 and flags ⊆ JUDGE_RESOLVE |
    /// JUDGE_REFUSE_PRIVATE (else FAULT BadRecords, quarantine + audit), then hands it to `PlaneJudge::judge` (§12.1).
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
    /// 1.6 growth, I_ISSUE_FOR_RESOURCE (BA-E8): core issues, seals and stores a credential for the verified
    /// caller, good only for `resource` (IR_RESOURCE `<kind>:<value>`); `flags` = ISSUE_ONCE?, `ttl_s` is clamped
    /// by core, `record` = IR_RECORD (≤ MAX_ISSUED_RECORD). Answered by I_ISSUED in `piece(FROM_CORE, 0,
    /// P_ISSUED)`.
    IssueForResource {
        check: u32,
        flags: u32,
        ttl_s: u64,
        resource: &'o str,
        record: Option<&'o [u8]>,
    },
    /// A credential operation under the original caller's authority.
    Credential {
        check: u32,
        flags: u32,
        argument: &'o [u8],
    },
    /// MEMBER_SET_HEALTH: the live health of the named member set `set` (1..=128 bytes of UTF-8), one of this
    /// instance's own block, for the plane's admin views. Answered by MEMBER_SET_HEALTH_ANS in the `FROM_CORE`
    /// piece (P_SET) core writes for these intents.
    MemberSetHealth {
        check: u32,
        set: &'o str,
    },
    /// Raw nested records (H_METHOD, PUSH_URL, PAIR*, BODY); core's push queue copies and owns them.
    Push {
        ttl_s: u64,
        recs: Records<'o>,
    },
    /// PUSH_TARGET: set (flags 0: H_METHOD, PUSH_URL, PUSH_TRUST?, PUSH_REF, PAIR*) or delete (PT_DELETE:
    /// PUSH_REF) the held push target of a task, validated by the adapter; core answers in P_PUSH.
    PushTarget {
        check: u32,
        flags: u32,
        ttl_s: u64,
        recs: Records<'o>,
    },
    /// A held PUSH (its tail opens with PUSH_REF: the target's reference and task, then BODY), validated by the
    /// adapter; core answers in P_PUSH. Decided once, when the record is read: never an addressed push.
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
    /// HANDLE: the server-issued handle this session acts on (1..=128 bytes of text). The anonymous
    /// caller's caller reference; nothing for a verified caller.
    Handle(&'o str),
    Finish,
    /// The nested REC_PRED*/REC_PUT*/REC_DEL* records, validated by the adapter; core runs PluginRecords::commit.
    Commit {
        check: u32,
        ops: Records<'o>,
    },
    Sight {
        party: &'o str,
        catalog: Option<[u8; 32]>,
        items: Records<'o>, /* TR_ITEM pairs */
    },
    Trust {
        check: u32,
        op: u32,
        party: &'o str,
        item: Option<(&'o str, Option<[u8; 32]>)>,
    },
    /// Round 7: TRUST with op = TRUST_VERIFY (decoded separately; `Trust` never carries TRUST_VERIFY).
    TrustVerify {
        check: u32,
        party: &'o str,
        payload: &'o [u8],
        signatures: &'o [u8],
    },
    /// head = H_METHOD/H_PATH/PAIR* for a held-request channel (carrier = `core_carrier::HTTP`), empty otherwise.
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
    /// The `demux` answer. Round 18: `tail` = the DX_BROADCAST key or the DX_OUTSTANDING fallback, empty otherwise;
    /// the adapter FAULTs every combination §8.6 DemuxRec forbids.
    Demux {
        slot: u64,
        flags: u32,
        tail: &'o [u8],
    },
    /// Round 10: EMIT (§12.23). K8 hands it to `LineCarriers::emit` with the instance's Caller.
    Emit {
        carrier: u64,
        bytes: &'o [u8],
    },
    /// Round 10: WORK (§12.24). OPEN carries `target` (WK_TARGET) and `lifetime_s` (WK_LIFETIME, the run's
    /// lifetime, 1..=RUN_LIFETIME_MAX_S); FIND and SETTLE carry `reference` (WK_REF).
    Work {
        check: u32,
        op: u32,
        target: Option<&'o str>,
        reference: Option<&'o str>,
        lifetime_s: Option<u32>,
    },
}
