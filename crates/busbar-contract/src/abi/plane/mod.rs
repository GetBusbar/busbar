// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE KIND'S ABI (`BUSBAR-1.6.0.md` THE DESIGN, the plugin ABI section): its
//! version, its table, the `in`/`out` of every op, its Statement tail, its generation snapshot and
//! its cancel vocabulary.
//!
//! A PLANE serves units: `slot::ARRIVE` classifies an arrival, `slot::ON_PIECE` is pushed every
//! piece of the unit's bytes and writes its answer into HOST buffers, reporting its CUMULATIVE units
//! with every piece, so a plane makes zero host calls per chunk. Backpressure is `emitted`/`more`:
//! a plane with more output than `reply_cap` answers `more = 1`, the kernel flushes, waits for the
//! socket to be writable and calls again. Money-blind: a plane reports what happened, in its own
//! billable classes by index; it never prices it.
//!
//! REQUEST-PATH RESULTS GO INTO HOST BUFFERS (memory class (i)). Every result an op produces —
//! reply bytes, reply head fields, unit counts, record writes — is written into a buffer the `in`
//! names as pointer + capacity; the bytes of fields and record writes go into the call's `arena`,
//! and the structs name them by `Span`. Nothing the host needs after the call lives in plugin
//! memory. Each `out` states `*_written` and `*_needed` per buffer; the short-buffer rule,
//! with its multi-buffer form, is stated once, on [`OutHead`](crate::abi::mechanism::call::OutHead).
//!
//! BACKPRESSURE IS NOT A SHORT BUFFER: `on_piece`'s reply bytes stream. A full `reply_buf` is READY
//! with `more = 1` (and at least one byte `emitted`); the kernel flushes, waits for the socket to be
//! writable and calls again. `emitted` is therefore never above `reply_cap` and has no `needed`.
//! THAT RE-CALL CARRIES NO NEW BYTES: it is an `on_piece` of the same unit with the SAME `from` as
//! the piece that answered `more = 1`, zero bytes, no `PIECE_*` flags and no status; the piece's
//! bytes were taken whole, and the re-call answers only what the first could not hold (the
//! transport's `YIELD_MORE` re-call, in the plane's terms).
//!
//! Input frame names in this legacy table describe historical fields. The current plane protocol
//! is defined in `busbar-plugin-abi`.
//!
//! ONE UNIT, ONE KEY. The kernel mints the unit's key and hands it to every op of the unit:
//! `ArriveIn::unit` and `OnPieceIn::unit`. The caller's head (target and fields) crosses ONCE,
//! at `arrive`; a plane keeps what it needs of it keyed by `unit`, and no piece re-sends it.
//!
//! THE KERNEL DRIVES THE ROUTE (`BUSBAR-1.6.0.md` Part 3, the plane driver). The kernel keeps the caller's body
//! and runs its own egress walk. Each attempt starts with an ATTEMPT piece (`FROM_KERNEL`,
//! `OnPieceIn::member`, `OnPieceIn::attempt_no`); the plane answers with the request bound for
//! the far end, its verb and target as explicit fields (`OnPieceOut::verb`,
//! `OnPieceOut::target`), then its protocol's fields and body. Far-end pieces come back
//! `FROM_FAR_END`, and the plane's answer may carry a `VERDICT_*` beside the walk's status table.
//! When a hook is bound, `slot::PROJECT` (pure, once per unit) writes the hook kind's own request
//! view, its prompt view and the body's end user; a request-stage hook's rewrite comes back to it
//! as `ProjectIn::rewrite`, which the plane applies to the body (`ProjectOut::rewritten`) and
//! re-projects. A duplex session's unsolicited output reaches the kernel through the instance's one driver
//! ticket: `drive` (`PlaneDriveIn`, `PlaneDriveOut`) names the ready sessions.
//!
//! WHAT CROSSES AND WHEN:
//!
//! * STATIC FACTS — the Statement's kind tail, [`PlaneTail`]: `'static`, signed in the manifest.
//! * CONFIG-DEPENDENT FACTS — the GENERATION SNAPSHOT, `PlaneSnapshot`, answered on `open`
//!   (`PlaneOpenOut`) and `refresh` (`PlaneRefreshOut`): valid until `retire` of that generation
//!   (memory class (ii)).
//! * SETTINGS — the `settings` blob `validate`, `open` and `refresh` receive has its `rate_card` and
//!   `fees` keys stripped by the kernel before it crosses (RED-tested at the kernel).
//! * NEEDS — a plane states its connection needs as `(transport, auth)` per direction in its
//!   Statement, as every kind does ([`Statement::needs`](crate::abi::mechanism::door::Statement),
//!   each a `Need`); the kernel instantiates them through the connector.
//!
//! CANCEL BILLING — the four 1.5.5 rules, pinned . The lifecycle `cancel`
//! answers a disposition ([`CANCEL_OK_PARTIAL`], [`CANCEL_FAILED`], [`CANCEL_ABORTED`]) and the
//! kernel bills from it by [`cancel_bills_reported_units`]:
//!
//! 1. A TRANSLATE-ABORT IS NEVER BILLED: a unit the plane aborted before the far end answered is
//!    [`CANCEL_ABORTED`], and bills nothing.
//! 2. ONLY FAR-END-REPORTED USAGE IS BILLED: of the cumulative units the last piece reported, only
//!    those whose source bills ([`units_bill`]: [`UNITS_REPORTED`], and [`UNITS_FLOOR`] for a
//!    delivered reply whose usage could not be read) count; [`UNITS_ESTIMATED`] never bills.
//! 3. A NON-STREAMED PARTIAL BILLS ZERO: [`CANCEL_OK_PARTIAL`] bills the reported units only when
//!    the reply was streamed to the caller; a cut whole-body reply bills `0`, unless the plane
//!    said done. A plane that said done (a READY answer that closed the unit) has stated its final
//!    usage, so that reply is not a partial, and whatever cancel follows bills the stated units.
//! 4. THE BUDGET REFUND IS A SEPARATE ACT: whatever the disposition, the kernel releases the unit's
//!    budget hold on its own path; cancel billing never folds the refund in and never returns it.
//!
//! [`CANCEL_FAILED`] bills nothing, except after the plane said done (rule 3).
//!
//! # The cancel rule
//!
//! A caller can cancel one of its own in-flight units by name. `arrive` names every unit it
//! classifies with an optional `ArriveOut::correlation`. The CANCEL KEY is (connection, the
//! arrival's authenticated principal, correlation): the principal is the one the kernel verified
//! for the arrival, never a value a plane reports, so a correlation is never connection-wide. A
//! subsequent arrival whose `ArriveOut::cancels` equals a live unit's correlation under the same
//! connection and principal is a cancel:
//!
//! 1. The cancel acts only AFTER its own arrival has passed the same authentication as any arrival.
//!    An arrival that is unauthenticated, or refused, cancels nothing.
//! 2. The kernel ends the named unit, whatever its shape (a one-shot unit included), through the
//!    lifecycle `cancel`, and bills it by [`cancel_bills_reported_units`] like any other cut. A
//!    cancel racing the unit's own end settles the unit's hold exactly once.
//! 3. The named unit is SILENCED: nothing of its reply that has not already reached the caller is
//!    written after the cancel.
//! 4. The cancel itself is a notice: it opens no hold, bills nothing and writes no reply.
//! 5. A `cancels` value naming no live unit, a finished unit, another connection's unit or ANOTHER
//!    PRINCIPAL's unit matches nothing and is ignored silently. It is never an error and never
//!    reveals that another principal's unit exists.
//! 6. A DUPLICATE correlation (an arrival whose key is already held by a live unit) is served, but
//!    it gets no cancel key: the key stays with the unit that claimed it first, the duplicate can
//!    never be cancelled by name, and a cancel naming the key ends only the first. That is the
//!    served baseline's behaviour, and the claim is never displaced.
//!
//! The kernel's key table is bounded by the connection's in-flight units: an entry leaves at its
//! unit's end, and the whole table at the connection's close. When to emit a cancel is the plane's
//! call; a plane whose protocol defines cancel only on some carriers leaves `cancels` at `0`
//! everywhere else.
//!
//! # The catalogue-moved tick
//!
//! A session that asked to be told when the catalogue moves (`EMIT_WATCH_CATALOGUE` on any of
//! its pieces) is given a `PIECE_CATALOGUE_MOVED` piece (`FROM_KERNEL`, no bytes) on its stream
//! when the catalogue generation moves. The watch is keyed by (session stream, the session's
//! authenticated principal, the one the kernel verified); a repeated WATCH is idempotent, and
//! `EMIT_UNWATCH_CATALOGUE` drops it, as does the session ending or being evicted, so the watch
//! set is bounded by live sessions. The kernel holds AT MOST ONE pending tick per watch: moves that
//! land while one is pending coalesce into it, so a slow plane never queues ticks. The plane keeps
//! what the session watches (its own bounded state) and answers the tick with whatever it tells the
//! session, or with nothing; a watch never widens what the session's principal may see.
//!
//! # A refused arrival
//!
//! An `arrive` that answers REFUSED states why in its `head.error`: the plane's own words, at most
//! `MAX_REFUSAL_TEXT` bytes. The kernel carries them to the plane's `refusal` as
//! `RefusalIn::text` with `REFUSAL_ARRIVE` and the arrival's claimant protocol, so the caller
//! is answered in the plane's protocol and words:
//!
//! 1. The bytes are opaque: the kernel never parses or changes them.
//! 2. More than `MAX_REFUSAL_TEXT` is a FAULT of that `arrive`; the kernel refuses the arrival in
//!    its own words (`REFUSAL_KERNEL`) and never cuts the text.
//! 3. The text reaches the caller only through the plane's `refusal` rendering.
//! 4. The kernel never logs or audits the text, since it may echo what the caller sent.
//! 5. `MAX_REFUSAL_TEXT` is at or above the largest field line a transport admits, so words that
//!    echo a field line the caller sent never overflow it.
//! 6. A refusal concerning an entry is audited without charging the caller.
//!
//! The caller's grant is judged before the entry's standing. A REFUSED
//!    `arrive` that names the entry its refusal concerns (a member set or a direct member, as
//!    its `ArriveOut::route` says, and its operation class and
//!    protocol) is held: the kernel judges the caller's identity and its grant over that entry
//!    first (a refusal there wins), then renders this refusal before admission, so nothing is
//!    charged. Its status may be 400 to 599 (the entry, not the caller, may be at fault). With
//!    `REFUSED_AFTER_ADMISSION` in `ArriveOut::refusal_flags` the refusal is held one step
//!    further: after the caller's identity and its grant over the entry, the kernel runs the
//!    entry's ADMISSION (its group limits and budget; a refusal there wins, in admission's own
//!    status and words), and only then renders this refusal. That rendering refunds or releases
//!    whatever admission held and runs no walk, no hook and no tap, so nothing is net-charged.
//!
//! `RefusalOut::status` lets the rendering name the status its protocol answers with; `0` keeps
//! the one the kernel chose. The gate-rejected audit marker is the kernel's: it sets it from
//! `REFUSAL_GATE`, and a plane never sets `RefusalOut::marker`.
//!
//! EVERY `PlaneDecl` FIELD, AND WHERE IT WENT (nothing dropped silently):
//!
//! | hot-lane `PlaneDecl` / `BuildCtx` | here |
//! |---|---|
//! | `abi` (preamble), `size`, `version` | the door: magic, mechanism version, `kind_abi`; [`crate::abi::mechanism::door::KindTailHead::size`] |
//! | `name` | [`crate::abi::mechanism::door::Statement::name`] |
//! | `section_key` | Statement: the `sections` entry flagged [`SECTION_DECLARING`](crate::abi::mechanism::door::SECTION_DECLARING) |
//! | `scope` | tail [`PlaneTail::scope`] |
//! | `label` | tail [`PlaneTail::label`] |
//! | `provided_carriers` | tail [`PlaneTail::ingress`] (`INGRESS_*` bits, same numbering) |
//! | `config_validate` | lifecycle `validate` |
//! | `build` | lifecycle `open` (`PlaneOpenIn`, `PlaneOpenOut`) |
//! | `hydrate` | kind op `slot::HYDRATE` |
//! | `start` | kind op `slot::START` |
//! | `admin_routes` | snapshot `PlaneSnapshot::admin_routes`; served through `slot::SERVE` |
//! | `openapi` | snapshot `PlaneSnapshot::openapi` |
//! | `dispatch` | kind ops `slot::ARRIVE` + `slot::ON_PIECE` (+ `slot::REFUSAL`) |
//! | `fallback` | tail [`TAIL_FALLBACK`] in [`PlaneTail::flags`] |
//! | `subject_noun`, `admin_noun`, `audit_kind` | tail, same names |
//! | `signing_domain`, `signing_kid_prefix` | tail, same names |
//! | `scope_kinds` | tail [`PlaneTail::scope_kinds`] |
//! | `owned_sections` | [`Statement::sections`](crate::abi::mechanism::door::Statement::sections) |
//! | `billable_classes` | tail [`PlaneTail::billable_classes`]; per-call units name them by index |
//! | `fee_units` | tail [`PlaneTail::fee_units`] |
//! | `claims` | snapshot `PlaneSnapshot::claims` |
//! | `admission` | snapshot `PlaneSnapshot::audience` + `PlaneSnapshot::resource_metadata` |
//! | `metric_families` | [`crate::abi::mechanism::door::Statement::families`] (per-call metrics by index) |
//! | `served_op_classes` | tail [`PlaneTail::op_classes`]; `ArriveOut::op_class` indexes it |
//! | `record_kinds` | tail [`PlaneTail::record_kinds`]; `RecordWrite::kind` indexes it |
//! | (new) chained record framing | tail [`PlaneTail::record_chains`] |
//! | (new) record retention rules (terminal-only vs by age) | tail [`PlaneTail::record_retentions`]; a kind not listed is purged by age |
//! | (new) refusal statuses per protocol and reason | tail [`PlaneTail::refusal_statuses`]; `RefusalIn::reason` |
//! | `dispatch_flags` / `DISPATCH_BLOCKS` | DROPPED — a plane never blocks (the design's plugin-ABI section: no blocking on the hot path). Replaced by [`PlaneTail::dispatch_shape`] |
//! | `required_sections` | Statement: [`SECTION_REQUIRED`](crate::abi::mechanism::door::SECTION_REQUIRED) on a `sections` entry |
//! | `BuildCtx.host`, `host_ctx` | `OpenIn::host` |
//! | `BuildCtx.config_*` | `OpenIn::settings` (`rate_card`/`fees` stripped) |
//! | `BuildCtx.resolved_refs_*` | `OpenIn::secrets` |
//! | `BuildCtx.public_url_*` | `PlaneOpenIn::public_url` |
//! | (new) protocol words and their default auth styles, `route_cost`, `cli_help` | tail |
//! | (new) needs, consumed sections, egress targets | Statement `needs`, [`SECTION_CONSUMED`](crate::abi::mechanism::door::SECTION_CONSUMED); tail [`PlaneTail::egress_targets`] |
//! | (new) kernel-owned trust keys | tail [`PlaneTail::trust_keys`] |
//! | (new) the section-level caller-credential refusal | tail [`PlaneTail::caller_credential_refusal`] |
//!
//! KERNEL-OWNED TRUST KEYS. The trust lifecycle (pin, re-verification cadence, demotion) is the
//! kernel's. A plane whose registrations carry those keys DECLARES them in its tail
//! ([`PlaneTail::trust_keys`], each a [`TrustKey`]): which per-registration key of its declaring
//! section holds the pin (`TRUST_PIN`), the re-verification bound (`TRUST_REVERIFY_TTL`) and the
//! recovery backoff (`TRUST_RECOVERY_BACKOFF`). The kernel parses and validates those keys; the
//! plane's own validator does not.

pub mod check;
pub mod collections;
pub use collections::{CollectionMode, RecordCollection};

use super::mechanism::call::{AbiStr, Blob};
use super::mechanism::door::KindTailHead;
use crate::caps::ReasonCode;

/// The plane kind's initial released ABI; v1.5.5 had no plane kind ABI.
/// Admission also requires the current layout fingerprint.
pub const ABI_VERSION: u32 = crate::abi::versions::PLANE.raw();

/// [`crate::abi::mechanism::lifecycle::CancelOut::disposition`]: the unit was cut after the far end
pub const CANCEL_OK_PARTIAL: u32 = 1;
/// The unit failed; nothing is billed.
pub const CANCEL_FAILED: u32 = 2;
/// The plane aborted the unit before the far end answered (a translate-abort); nothing is billed.
pub const CANCEL_ABORTED: u32 = 3;

/// THE CANCEL BILLING RULE (the four 1.5.5 rules, this module's doc): whether the kernel bills the
#[must_use]
pub const fn cancel_bills_reported_units(disposition: u32, streamed: bool) -> bool {
    disposition == CANCEL_OK_PARTIAL && streamed
}

/// [`PlaneTail::flags`]: the one plane that is the fallback catch-all.
pub const TAIL_FALLBACK: u32 = 1;
/// [`PlaneTail::flags`]: the plane answers health probes. A probe is a kernel-originated unit
pub const TAIL_PROBES: u32 = 1 << 1;
/// [`PlaneTail::flags`]: the plane's request-stage hooks run GATE-FIRST (spec Part 3 section 12
pub const TAIL_HOOKS_GATED: u32 = 1 << 2;
/// [`PlaneTail::flags`]: the plane takes a unit's refusal as a piece first where the unit's hop
pub const TAIL_REFUSED_PIECE: u32 = 1 << 3;
/// The plane can resolve `ROUTE_AUTHENTICATED` through its optional continuation.
pub const TAIL_AUTHENTICATED_ROUTE: u32 = 1 << 4;

/// `Claim::flags`: the target matches exactly. Without it (and without [`CLAIM_PATTERN`]), the
pub const CLAIM_EXACT: u32 = 1 << 1;
/// `Claim::flags`: the target is a path pattern. Each `/`-separated segment is a literal, or a
pub const CLAIM_PATTERN: u32 = 1 << 2;

/// [`PlaneTail::ingress`]: a request expecting one reply.
pub const INGRESS_REQUEST_RESPONSE: u32 = 1;
/// [`PlaneTail::ingress`]: a request expecting a streamed reply.
pub const INGRESS_RESPONSE_STREAM: u32 = 1 << 1;
/// [`PlaneTail::ingress`]: an in/out session either side may originate.
pub const INGRESS_DUPLEX_SESSION: u32 = 1 << 2;
/// [`PlaneTail::ingress`]: a host-initiated, reply-less pull.
pub const INGRESS_SUBSCRIPTION: u32 = 1 << 3;
/// [`PlaneTail::ingress`]: many concurrent stateful connections.
pub const INGRESS_ACCEPT_LOOP: u32 = 1 << 4;

/// [`PlaneTail::dispatch_shape`]: the kernel gathers the caller's whole body and pushes it as one
pub const SHAPE_WHOLE: u32 = 0;
/// [`PlaneTail::dispatch_shape`]: the kernel pushes the caller's bytes piece by piece as they
pub const SHAPE_PIECEWISE: u32 = 1;

/// [`RecordChain::framing`]: each field of the record's digest is length-prefixed.
pub const CHAIN_LENGTH_PREFIXED: u32 = 1;
/// [`RecordChain::framing`]: the fields of the record's digest are joined by `|`.
pub const CHAIN_PIPE_SEPARATED: u32 = 2;
/// [`RecordChain::flags`]: the record's scope enters its digest.
pub const CHAIN_DIGESTS_SCOPE: u32 = 1;

/// THE WIRE REFUSAL CODES: a refusal reason as it crosses the plane ABI ([`RefusalStatus::reason`],
/// `RefusalIn::reason`). Every number is written out and the table is APPEND-ONLY: a code never
/// changes meaning, and a reason the kernel's vocabulary gains takes the next number here. The
/// kernel's vocabulary maps to and from it (`reason_code`, [`reason_of`]) by name, derived from
/// its one table (`caps::ReasonCode`), so a new reason cannot be left off. This crate's tests pin
/// every code to its word.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalCode {
    /// `InFlightCap`.
    InFlightCap = 0,
    /// `CursorBudget`.
    CursorBudget = 1,
    /// `CredentialBudget`.
    CredentialBudget = 2,
    /// `SessionBudget`.
    SessionBudget = 3,
    /// `SpillBudget`.
    SpillBudget = 4,
    /// `ScratchExhausted`.
    ScratchExhausted = 5,
    /// `RateLimited`.
    RateLimited = 6,
    /// `BodyTooLarge`.
    BodyTooLarge = 7,
    /// `OpenSlotBusy`.
    OpenSlotBusy = 8,
    /// `DecodeFailed`.
    DecodeFailed = 9,
    /// `SchemeNotDeclared`.
    SchemeNotDeclared = 10,
    /// `SessionUnbound`.
    SessionUnbound = 11,
    /// `Unauthenticated`.
    Unauthenticated = 12,
    /// `ChallengeExhausted`.
    ChallengeExhausted = 13,
    /// `Revoked`.
    Revoked = 14,
    /// `ScopeDenied`.
    ScopeDenied = 15,
    /// The caller's grant does not cover the named member set.
    MemberSetNotPermitted = 16,
    /// `NoRate`.
    NoRate = 17,
    /// `HookVeto`.
    HookVeto = 18,
    /// `NoDestination`.
    NoDestination = 19,
    /// `OverBudget`.
    OverBudget = 20,
    /// `GroupFrozen`.
    GroupFrozen = 21,
    /// `Unpriced`.
    Unpriced = 22,
    /// `OverdraftCeiling`.
    OverdraftCeiling = 23,
    /// `StaleSlice`.
    StaleSlice = 24,
    /// `DurabilityUnavailable`.
    DurabilityUnavailable = 25,
    /// `TierMismatch`.
    TierMismatch = 26,
    /// `Replayed`.
    Replayed = 27,
    /// `InFlight`.
    InFlight = 28,
    /// `DestinationBudgetExhausted`.
    DestinationBudgetExhausted = 29,
    /// `BreakerOpen`.
    BreakerOpen = 30,
    /// `DestinationUnreachable`.
    DestinationUnreachable = 31,
    /// `MeterDisputed`.
    MeterDisputed = 32,
    /// `HandoffMismatch`.
    HandoffMismatch = 33,
    /// `PlanePanic`.
    PlanePanic = 34,
    /// `TaskLost`.
    TaskLost = 35,
    /// `Stalled`.
    Stalled = 36,
    /// `SecretPlaceholder`.
    SecretPlaceholder = 37,
    /// `Drain`.
    Drain = 38,
    /// `Superseded`.
    Superseded = 39,
    /// `ClientGone`.
    ClientGone = 40,
    /// `DeadlineExceeded`.
    DeadlineExceeded = 41,
    /// `Untrusted`.
    Untrusted = 42,
    /// `CredentialUnavailable`.
    CredentialUnavailable = 43,
    /// `MethodNotAllowed`.
    MethodNotAllowed = 44,
    /// `Internal`.
    Internal = 45,
    /// THE WALK'S EXHAUSTION, NOTHING SENT: the attempt had no member in hand when its request
    /// was to go out. This and every `Unsent*` code below is a kernel-to-plane reason alone: it
    /// rides the walk's exhausted refused piece ([`TAIL_REFUSED_PIECE`]) in place of
    /// [`RefusalCode::BreakerOpen`] when no attempt of the walk sent a request, naming why the
    /// last one did not, so a plane can tell a hop that never left from one that left and failed
    /// over. It is no reason the kernel's vocabulary holds: [`reason_of`] decodes it to nothing,
    /// and a plane never states it.
    UnsentNoAttempt = 46,
    /// Nothing sent: the member has no route on this node.
    UnsentNoRoute = 47,
    /// Nothing sent: the far request named a need its member has no binding for.
    UnsentNeedUnbound = 48,
    /// Nothing sent: the far request's target is not a path.
    UnsentTargetNotPath = 49,
    /// Nothing sent: a field of the far request is named by no RFC 9110 token.
    UnsentFieldName = 50,
    /// Nothing sent: the dispatch could not be recorded before the dial.
    UnsentUnrecorded = 51,
    /// Nothing sent: the member's auth call answered no fields.
    UnsentAuthFailed = 52,
    /// Nothing sent: the connection table refused to open the attempt.
    UnsentOpenRefused = 53,
}

impl RefusalCode {
    /// Every code, in number order.
    pub const ALL: &'static [RefusalCode] = &[
        RefusalCode::InFlightCap,
        RefusalCode::CursorBudget,
        RefusalCode::CredentialBudget,
        RefusalCode::SessionBudget,
        RefusalCode::SpillBudget,
        RefusalCode::ScratchExhausted,
        RefusalCode::RateLimited,
        RefusalCode::BodyTooLarge,
        RefusalCode::OpenSlotBusy,
        RefusalCode::DecodeFailed,
        RefusalCode::SchemeNotDeclared,
        RefusalCode::SessionUnbound,
        RefusalCode::Unauthenticated,
        RefusalCode::ChallengeExhausted,
        RefusalCode::Revoked,
        RefusalCode::ScopeDenied,
        RefusalCode::MemberSetNotPermitted,
        RefusalCode::NoRate,
        RefusalCode::HookVeto,
        RefusalCode::NoDestination,
        RefusalCode::OverBudget,
        RefusalCode::GroupFrozen,
        RefusalCode::Unpriced,
        RefusalCode::OverdraftCeiling,
        RefusalCode::StaleSlice,
        RefusalCode::DurabilityUnavailable,
        RefusalCode::TierMismatch,
        RefusalCode::Replayed,
        RefusalCode::InFlight,
        RefusalCode::DestinationBudgetExhausted,
        RefusalCode::BreakerOpen,
        RefusalCode::DestinationUnreachable,
        RefusalCode::MeterDisputed,
        RefusalCode::HandoffMismatch,
        RefusalCode::PlanePanic,
        RefusalCode::TaskLost,
        RefusalCode::Stalled,
        RefusalCode::SecretPlaceholder,
        RefusalCode::Drain,
        RefusalCode::Superseded,
        RefusalCode::ClientGone,
        RefusalCode::DeadlineExceeded,
        RefusalCode::Untrusted,
        RefusalCode::CredentialUnavailable,
        RefusalCode::MethodNotAllowed,
        RefusalCode::Internal,
        RefusalCode::UnsentNoAttempt,
        RefusalCode::UnsentNoRoute,
        RefusalCode::UnsentNeedUnbound,
        RefusalCode::UnsentTargetNotPath,
        RefusalCode::UnsentFieldName,
        RefusalCode::UnsentUnrecorded,
        RefusalCode::UnsentAuthFailed,
        RefusalCode::UnsentOpenRefused,
    ];

    /// Whether the code is one of the `Unsent*` codes: the walk's exhaustion with no attempt's
    #[must_use]
    pub const fn unsent(self) -> bool {
        matches!(
            self,
            RefusalCode::UnsentNoAttempt
                | RefusalCode::UnsentNoRoute
                | RefusalCode::UnsentNeedUnbound
                | RefusalCode::UnsentTargetNotPath
                | RefusalCode::UnsentFieldName
                | RefusalCode::UnsentUnrecorded
                | RefusalCode::UnsentAuthFailed
                | RefusalCode::UnsentOpenRefused
        )
    }

    /// The number on the wire.
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// The code `code` names; `None` for a number the table does not hold.
    #[must_use]
    pub const fn of(code: u32) -> Option<RefusalCode> {
        if (code as usize) < Self::ALL.len() {
            Some(Self::ALL[code as usize])
        } else {
            None
        }
    }
}

const _: () = {
    let mut i = 0;
    while i < RefusalCode::ALL.len() {
        assert!(RefusalCode::ALL[i] as usize == i);
        i += 1;
    }
};

/// A kernel refusal reason's wire code, as the code.
#[must_use]
pub const fn wire_code(reason: ReasonCode) -> RefusalCode {
    reason.wire()
}

/// Returns the reason a plane can state. Unknown codes, codes without a mapped reason,
/// and the kernel-only overdraft ceiling and stale slice reasons yield `None`.
#[must_use]
pub const fn reason_of(code: u32) -> Option<ReasonCode> {
    let Some(c) = RefusalCode::of(code) else {
        return None;
    };
    match ReasonCode::of_wire(c) {
        Some(ReasonCode::OverdraftCeiling | ReasonCode::StaleSlice) => None,
        r => r,
    }
}

/// THE ONE REFUSAL CLASSIFICATION: which family of answer a refusal reason gets, whatever the
/// plane.
///
/// A refusal reason is the kernel's own word, and a client never sees it. A client sees the plane's
/// rendering of it. Before this table there were eight hand-copied reason matches, and they
/// disagreed: the kernel's default status, three renderers in one plane, one in each of four
/// others, and the admin surface's. One of them still ended in a catch-all that answered a rate
/// limit, a spent budget or a frozen group as "internal", which tells a caller the node broke when
/// it was a policy refusal, so the caller retries the wrong thing. 1.5.5 never did that: on its one
/// plane each limit reason has its own status and kind (v1.5.5 `crates/busbar/src/ingress/mod.rs:
/// 237-305`: rate 429 `rate_limit_error`, budget 429 `insufficient_quota`, frozen group 403
/// `permission_error`), and none becomes a 500.
///
/// So the reason-to-class grouping lives ONCE, in the reason table, and a plane holds only a
/// class-to-wire table: its own codes and words. The grouping follows the one plane 1.5.5 shipped (owner correction
/// 2026-09-28): each class has one kernel default status, and that default plus that plane's stated
/// per-reason rows reproduce every status it answered, byte for byte, against the 1.5.5 golden
/// cells.
///
/// The grouping is a column of the one reason table (`caps::ReasonCode`'s `reasons!` rows), so a
/// reason added without a class does not compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalClass {
    /// The plane could not read the request.
    Unreadable,
    /// The request was readable, and this node will not take it as asked: an unbillable name, a
    /// replayed or superseded idempotency key.
    Rejected,
    /// No usable authority: no credential, a revoked one, or an exchange that never produced one.
    Unauthenticated,
    /// The caller is known and may not do this.
    Forbidden,
    /// The request, or what it needs held, is larger than the node allows.
    TooLarge,
    /// The caller is over its arrival rate.
    Throttled,
    /// The node's in-flight table, or the idempotency key's unit, is busy.
    Busy,
    /// A money cap in the caller's chain has no headroom.
    QuotaExhausted,
    /// There is nowhere for the request to go.
    NotFound,
    /// A destination exists, and the way to it is shut: unreachable, breaker open, or its budget
    /// spent.
    Unreachable,
    /// The node cannot take the unit now: capacity, drain, journal, or the client left.
    Unavailable,
    /// The unit ran out of time.
    Timeout,
    /// A plane call panicked.
    PlaneFault,
    /// The node got something wrong and says so without saying what.
    NodeFault,
}

impl RefusalClass {
    /// Every class.
    pub const ALL: &'static [RefusalClass] = &[
        RefusalClass::Unreadable,
        RefusalClass::Rejected,
        RefusalClass::Unauthenticated,
        RefusalClass::Forbidden,
        RefusalClass::TooLarge,
        RefusalClass::Throttled,
        RefusalClass::Busy,
        RefusalClass::QuotaExhausted,
        RefusalClass::NotFound,
        RefusalClass::Unreachable,
        RefusalClass::Unavailable,
        RefusalClass::Timeout,
        RefusalClass::PlaneFault,
        RefusalClass::NodeFault,
    ];
}

/// The class of a kernel refusal reason: its row of the reason table, which `RefusalCode::class`
#[must_use]
pub const fn class_of(reason: ReasonCode) -> RefusalClass {
    reason.class()
}

/// One operation class the plane serves one level down, and the display name a refusal naming the
/// plane reads.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct OpClass {
    /// The operation class.
    pub op: AbiStr,
    /// The plane's display name.
    pub name: AbiStr,
}

/// A declared reporting/cap parent for a disjoint raw class. Both indices name billable classes.
/// The host adds each raw count to its ancestors only in derived views, never in pricing.
/// Parents may receive their own disjoint raw counts (for legacy/unsplit usage). A plane must
/// never emit an inclusive parent total alongside the children that comprise that total.
/// Static declaration builders cannot retain a temporary edge list:
///
/// ```compile_fail,E0597
/// use busbar_contract::abi::plane::{ClassParent, PlaneTail};
/// fn dangling() -> PlaneTail {
///     let edges = [ClassParent { child: 1, parent: 0 }];
///     PlaneTail::EMPTY.with_class_parents(&edges)
/// }
/// ```
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassParent {
    /// Child index into [`PlaneTail::billable_classes`].
    pub child: u32,
    /// Parent index into [`PlaneTail::billable_classes`].
    pub parent: u32,
}

/// One term of the plane's route cost: `cheapest` = Σ price(class) × weight.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RouteCost {
    /// Index into [`PlaneTail::billable_classes`].
    pub class: u32,
    /// Alignment padding.
    pub _reserved: u32,
    /// The weight.
    pub weight: f64,
}

/// One chained record kind and the framing its chain keeps. The host frames each record's prelude
/// (previous digest, scope, sequence) in this framing, joins the plane's own field bytes and
/// verifies the chain, so a chain written before this ABI still verifies. A record kind no entry
/// names is not chained. This framing is the plane's record chains' only: the kernel's own audit
/// chain is the one fixed record.
///
/// ON A CHAINED KIND:
/// * A `RECORD_PUT` APPENDS: its `key` is the chain's SCOPE (UTF-8, never empty, never ending in
///   what a listed key ends in) and its `value` the record's own fields, already in the framing
///   (pipe-separated: each field after a `|`, the first included). The host is the chain's
///   authority: it takes the scope's next sequence and its tail's digest, frames the prelude, seals
///   the record and keeps it once the store took it. A put of an EMPTY value drops the whole chain
///   (the tombstone of each record), and its next append starts again at sequence `1`.
/// * `records.list` answers each record as `(chain_key(scope, seq), the plane's own bytes)`
///   (`crate::services::chain_key`), every chain VERIFIED first: a chain that does not verify is
///   announced by one more span, keyed by the bare scope (it sorts ahead of the chain's records),
///   whose value is the break in words; its records are still answered (a detection never
///   deletes). An append is read back once the store took it, never from the write queue.
/// * `records.get` is refused: a chain is read whole, through `records.list`.
/// * `records.claim` is the kind's as any other's: its claims never touch the chain.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RecordChain {
    /// Index into [`PlaneTail::record_kinds`].
    pub kind: u32,
    /// [`CHAIN_LENGTH_PREFIXED`] | [`CHAIN_PIPE_SEPARATED`].
    pub framing: u32,
    /// [`CHAIN_DIGESTS_SCOPE`] or `0`.
    pub flags: u32,
    /// Alignment padding.
    pub _reserved: u32,
}

impl RecordChain {
    /// THE EMPTY DECLARATION: every field zero (NULL lists, empty strings, no flags). A plugin
    pub const ZERO: Self = Self {
        kind: 0,
        framing: 0,
        flags: 0,
        _reserved: 0,
    };
}

/// One record kind's RETENTION RULE, as the plane declares it: which of the kind's rows older than
/// a purge's cutoff the host's purge drops. The host passes the rule with every purge of the kind
/// (the store ABI's `KindBeforeIn::retention`), so no store infers it from the kind's name. A kind
/// the plane lists no rule for is purged by age (`RETENTION_AGE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordRetention {
    /// Index into [`PlaneTail::record_kinds`].
    pub kind: u32,
    /// `RETENTION_AGE` |
    /// [`RETENTION_TERMINAL_ONLY`](crate::host_records::RETENTION_TERMINAL_ONLY).
    pub rule: u32,
}

/// One pin mechanism a `TRUST_PIN` key accepts, as the operator spells it.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PinMechanism {
    /// The config token.
    pub token: AbiStr,
    /// `MECHANISM_ROOT` (with `MECHANISM_PEER_KEY` where its material is the far end's key) or
    /// `0`.
    pub flags: u32,
    /// Alignment padding.
    pub _reserved: u32,
}

/// The status one refusal reason wears in one protocol (or in every protocol, with the
/// any-protocol index). The kernel chooses a refusal's status from the plane's rows: the row
/// for the unit's protocol, else the any-protocol row, else its own default. A plane whose
/// protocols answer the same condition with different statuses states each here, so the
/// status a client reads is the protocol's own.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusalStatus {
    /// Index into [`PlaneTail::protocols`], or the any-protocol index.
    pub protocol: u32,
    /// The reason's code (`reason_code`).
    pub reason: u32,
    /// The status number, 400 to 599.
    pub status: u32,
    /// Alignment padding.
    pub _reserved: u32,
}

/// One per-registration key of the plane's declaring section that the KERNEL parses for the trust
/// lifecycle. At most one key per role.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TrustKey {
    /// The key, as written inside one registration.
    pub key: AbiStr,
    /// `TRUST_PIN` | `TRUST_REVERIFY_TTL` | `TRUST_RECOVERY_BACKOFF` |
    /// `TRUST_PRIVATE_REACH` | `TRUST_ITEM_APPROVALS`.
    pub role: u32,
    /// `PIN_FINGERPRINT` on a pin; `0` otherwise.
    pub flags: u32,
    /// A duration key's value when a registration writes none; absent = zero. A pin has none. On a
    /// `TRUST_ITEM_APPROVALS` key: the field of each item's object holding its approved digest.
    pub default: AbiStr,
    /// A pin's mechanisms; empty for a duration key.
    pub mechanisms: *const PinMechanism,
    /// How many.
    pub mechanisms_len: usize,
}

/// HOW THE TRUST KEY ROW IS MADE: from [`TrustKey::EMPTY`], its plain fields set
impl TrustKey {
    /// Nothing stated: every string absent, every list empty, every number zero.
    pub const EMPTY: TrustKey = TrustKey {
        key: AbiStr::ABSENT,
        role: 0,
        flags: 0,
        default: AbiStr::ABSENT,
        mechanisms: std::ptr::null(),
        mechanisms_len: 0,
    };

    abi_lists! {
        mechanisms, mechanisms_len: PinMechanism
            => mechanisms_ptr, with_mechanisms, with_raw_mechanisms;
    }
}

/// THE PLANE'S STATEMENT TAIL: static facts, `'static` data.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PlaneTail {
    /// The tail head.
    pub head: KindTailHead,
    /// [`TAIL_FALLBACK`] | [`TAIL_PROBES`] | [`TAIL_HOOKS_GATED`] | [`TAIL_REFUSED_PIECE`] |
    /// [`TAIL_AUTHENTICATED_ROUTE`]; any other bit refuses the load.
    pub flags: u32,
    /// `INGRESS_*` bits.
    pub ingress: u32,
    /// `SHAPE_*`.
    pub dispatch_shape: u32,
    /// `ANSWER_LAYOUT` as the plugin was built: the layout it writes its answers in. The loader
    /// refuses a plane whose number is not the host's (a tail that predates the word states `0`,
    /// the padding it was), naming the rebuild.
    pub answer_layout: u32,
    /// The scope label.
    pub scope: AbiStr,
    /// The human label.
    pub label: AbiStr,
    /// What one registration on this plane is called.
    pub subject_noun: AbiStr,
    /// The singular noun for one registration in its named-definition section.
    pub admin_noun: AbiStr,
    /// The record resource kind for a registration.
    pub audit_kind: AbiStr,
    /// The versioned signing domain; absent = the plane signs nothing.
    pub signing_domain: AbiStr,
    /// The signature `kid` prefix; absent = the plane signs nothing.
    pub signing_kid_prefix: AbiStr,
    /// The plane's command-line help text, in the `cli_help` grammar.
    pub cli_help: AbiStr,
    /// Its protocol words; each per-call protocol index names one.
    pub protocols: *const AbiStr,
    /// How many.
    pub protocols_len: usize,
    /// The grant kinds that admit traffic, `scope`'s first.
    pub scope_kinds: *const AbiStr,
    /// How many.
    pub scope_kinds_len: usize,
    /// The operation classes it serves.
    pub op_classes: *const OpClass,
    /// How many.
    pub op_classes_len: usize,
    /// Its billable classes; [`UnitCount::class`] indexes them.
    pub billable_classes: *const BillableClass,
    /// How many.
    pub billable_classes_len: usize,
    /// Its route cost.
    pub route_cost: *const RouteCost,
    /// How many.
    pub route_cost_len: usize,
    /// The fee units it counts.
    pub fee_units: *const AbiStr,
    /// How many.
    pub fee_units_len: usize,
    /// The record kinds it keeps; `RecordWrite::kind` indexes them.
    pub record_kinds: *const AbiStr,
    /// How many.
    pub record_kinds_len: usize,
    /// The config paths, inside its sections, that name its egress targets.
    pub egress_targets: *const AbiStr,
    /// How many.
    pub egress_targets_len: usize,
    /// Its chained record kinds, each with its framing; at most one entry per kind.
    pub record_chains: *const RecordChain,
    /// How many.
    pub record_chains_len: usize,
    /// The per-registration keys the kernel parses for the trust lifecycle.
    pub trust_keys: *const TrustKey,
    /// How many.
    pub trust_keys_len: usize,
    /// The statuses its refusals wear where they are not the kernel's defaults; at most one entry
    /// per `(protocol, reason)`.
    pub refusal_statuses: *const RefusalStatus,
    /// How many.
    pub refusal_statuses_len: usize,
    /// The plane's own sentence refusing the reserved `upstream_credentials: passthrough` section
    /// default, emitted by the kernel verbatim; NULL when forwarding the caller's credential is
    /// legitimate on this plane.
    pub caller_credential_refusal: AbiStr,
    /// The admin routes the plane serves, read by the kernel
    /// from its Statement: each verb, target relative to the
    /// admin mount, flags and audit word, as its snapshots publish them. NULL/0 = none. A tail
    /// addition.
    pub admin_routes: *const AdminRoute,
    /// How many.
    pub admin_routes_len: usize,
    /// THE OPENAPI PATH FRAGMENT of those admin routes: a JSON object keyed by each target relative
    /// to the admin mount (the kernel keys it under the mount when it merges the admin document);
    /// absent = none. A tail addition.
    pub admin_openapi: Blob,
    /// THE PLANE'S STREAM CEILING, seconds: how long a
    /// unit whose `arrive` stated `ROUTE_STREAM` may run, measured from the moment its route is
    /// known. The kernel stamps it as the unit's deadline, so it bounds the whole streamed answer
    /// and a caller that stops reading it alike: when it passes, the unit is cut
    /// (`DeadlineExceeded`) and bills what it delivered (Part 2 #62). `0` = NO ceiling: the
    /// streamed answer runs to its own end and a stalled caller holds it until the caller goes, as
    /// the previous release served it. A tail addition: a tail whose `size` ends before it
    /// states `0`.
    pub stream_ceiling_secs: u64,
    /// THE LANE WORDS THE PLANE MAY STATE ON ITS ATTEMPTS' COUNTERS, declared once (beside the
    /// operator's entry names, the only other words `OnPieceOut::metric_lane` may carry): a
    /// closed vocabulary of its own, so a plane can never mint a time series per distinct string.
    /// At most [`MAX_METRIC_LANES`] words, each named, none twice. NULL/0 = none. A tail addition.
    pub metric_lanes: *const AbiStr,
    /// How many.
    pub metric_lanes_len: usize,
    /// THE RETENTION RULE OF EACH RECORD KIND THAT IS NOT PURGED BY AGE ([`RecordRetention`]): at
    /// most one entry per kind, each naming a kind of [`PlaneTail::record_kinds`]. A kind not listed
    /// is purged by age. NULL/0 = none. A tail addition: a tail whose `size` ends before it lists
    /// none.
    pub record_retentions: *const RecordRetention,
    /// How many.
    pub record_retentions_len: usize,
    /// Response media types whose bodies must be delivered piece by piece. NULL/0 = none.
    /// Append-only: a tail ending before this list declares none.
    pub streaming_content_types: *const AbiStr,
    /// How many.
    pub streaming_content_types_len: usize,
    /// A forest of reporting/cap parents over the disjoint raw classes. Same-family only;
    /// no fee classes, cycles or repeated children. NULL/0 = no parents. Append-only.
    pub class_parents: *const ClassParent,
    /// How many parent edges.
    pub class_parents_len: usize,
}

/// HOW THE PLANE KIND TAIL IS MADE: from [`PlaneTail::EMPTY`], its plain fields
impl PlaneTail {
    /// Nothing stated: every string absent, every list empty, every number zero; the head
    pub const EMPTY: PlaneTail = PlaneTail {
        head: KindTailHead {
            size: core::mem::size_of::<PlaneTail>() as u32,
            _reserved: 0,
        },
        flags: 0,
        ingress: 0,
        dispatch_shape: 0,
        answer_layout: 0,
        scope: AbiStr::ABSENT,
        label: AbiStr::ABSENT,
        subject_noun: AbiStr::ABSENT,
        admin_noun: AbiStr::ABSENT,
        audit_kind: AbiStr::ABSENT,
        signing_domain: AbiStr::ABSENT,
        signing_kid_prefix: AbiStr::ABSENT,
        cli_help: AbiStr::ABSENT,
        protocols: std::ptr::null(),
        protocols_len: 0,
        scope_kinds: std::ptr::null(),
        scope_kinds_len: 0,
        op_classes: std::ptr::null(),
        op_classes_len: 0,
        billable_classes: std::ptr::null(),
        billable_classes_len: 0,
        route_cost: std::ptr::null(),
        route_cost_len: 0,
        fee_units: std::ptr::null(),
        fee_units_len: 0,
        record_kinds: std::ptr::null(),
        record_kinds_len: 0,
        egress_targets: std::ptr::null(),
        egress_targets_len: 0,
        record_chains: std::ptr::null(),
        record_chains_len: 0,
        trust_keys: std::ptr::null(),
        trust_keys_len: 0,
        refusal_statuses: std::ptr::null(),
        refusal_statuses_len: 0,
        caller_credential_refusal: AbiStr::ABSENT,
        admin_routes: std::ptr::null(),
        admin_routes_len: 0,
        admin_openapi: Blob::ABSENT,
        stream_ceiling_secs: 0,
        metric_lanes: std::ptr::null(),
        metric_lanes_len: 0,
        record_retentions: std::ptr::null(),
        record_retentions_len: 0,
        streaming_content_types: std::ptr::null(),
        streaming_content_types_len: 0,
        class_parents: std::ptr::null(),
        class_parents_len: 0,
    };

    abi_lists! {
        protocols, protocols_len: AbiStr => protocols_ptr, with_protocols, with_raw_protocols;
        scope_kinds, scope_kinds_len: AbiStr
            => scope_kinds_ptr, with_scope_kinds, with_raw_scope_kinds;
        op_classes, op_classes_len: OpClass => op_classes_ptr, with_op_classes, with_raw_op_classes;
        billable_classes, billable_classes_len: BillableClass
            => billable_classes_ptr, with_billable_classes, with_raw_billable_classes;
        route_cost, route_cost_len: RouteCost
            => route_cost_ptr, with_route_cost, with_raw_route_cost;
        fee_units, fee_units_len: AbiStr => fee_units_ptr, with_fee_units, with_raw_fee_units;
        record_kinds, record_kinds_len: AbiStr
            => record_kinds_ptr, with_record_kinds, with_raw_record_kinds;
        egress_targets, egress_targets_len: AbiStr
            => egress_targets_ptr, with_egress_targets, with_raw_egress_targets;
        record_chains, record_chains_len: RecordChain
            => record_chains_ptr, with_record_chains, with_raw_record_chains;
        trust_keys, trust_keys_len: TrustKey
            => trust_keys_ptr, with_trust_keys, with_raw_trust_keys;
        refusal_statuses, refusal_statuses_len: RefusalStatus
            => refusal_statuses_ptr, with_refusal_statuses, with_raw_refusal_statuses;
        admin_routes, admin_routes_len: AdminRoute
            => admin_routes_ptr, with_admin_routes, with_raw_admin_routes;
        class_parents, class_parents_len: ClassParent
            => class_parents_ptr, with_class_parents, with_raw_class_parents;
        streaming_content_types, streaming_content_types_len: AbiStr
            => streaming_content_types_ptr, with_streaming_content_types, with_raw_streaming_content_types;
        metric_lanes, metric_lanes_len: AbiStr
            => metric_lanes_ptr, with_metric_lanes, with_raw_metric_lanes;
    }
}

/// The most lane words a plane's tail may declare ([`PlaneTail::metric_lanes`]).
pub const MAX_METRIC_LANES: usize = 16;

/// One admin route the built plane serves through `slot::SERVE`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdminRoute {
    /// The verb.
    pub verb: AbiStr,
    /// The target path.
    pub target: AbiStr,
    /// `ROUTE_PUBLIC`, with `ROUTE_CARRIES_OWN_TOKEN` beside it where it is set, or `0`.
    pub flags: u32,
    /// Alignment padding.
    pub _reserved: u32,
    /// The word the kernel's audit row names a served request by; empty = never audited.
    pub audit_verb: AbiStr,
}

// Neutral wire quantities remain source-compatible for existing planes.
pub use crate::abi::measurement::{
    units_bill, BillableClass, UnitCount, UNITS_ESTIMATED, UNITS_ESTIMATED_MICROS, UNITS_FLOOR,
    UNITS_FLOOR_MICROS, UNITS_REPORTED, UNITS_REPORTED_MICROS,
};
