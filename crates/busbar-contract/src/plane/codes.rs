// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane vocabulary core keeps: refusal, route, audit, record, claim and cancel numbers and their pure readers.
//!
//! These names are core's own and are defined here: they moved out of the old plugin interface
//! folder `abi/`, whose `abi::plane`, `abi::plane::check` and `abi::plane::collections` paths
//! only re-export them until `abi/` is deleted. Nothing here is part of the plugin interface.
//!
//! THE PLANE VOCABULARY CORE STILL READS from the old plane ABI: its version, its cancel
//! dispositions and billing rule, its claim flags, its record-chain framing and retention rule,
//! its wire refusal codes and their classes, and the neutral unit counts. The plane protocol
//! itself is defined in `busbar-plugin-abi`.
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

mod check;
mod collections;
pub use check::{claim_pattern, claim_selector, raw_affix, raw_affix_matches};
pub use collections::{CollectionMode, RecordCollection};

use crate::caps::ReasonCode;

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

/// `Claim::flags`: the target matches exactly. Without it (and without [`CLAIM_PATTERN`]), the
pub const CLAIM_EXACT: u32 = 1 << 1;
/// `Claim::flags`: the target is a path pattern. Each `/`-separated segment is a literal, or a
pub const CLAIM_PATTERN: u32 = 1 << 2;

/// [`RecordChain::framing`]: each field of the record's digest is length-prefixed.
pub const CHAIN_LENGTH_PREFIXED: u32 = 1;
/// [`RecordChain::framing`]: the fields of the record's digest are joined by `|`.
pub const CHAIN_PIPE_SEPARATED: u32 = 2;
/// [`RecordChain::flags`]: the record's scope enters its digest.
pub const CHAIN_DIGESTS_SCOPE: u32 = 1;

/// THE WIRE REFUSAL CODES: a refusal reason as it crosses the plane ABI
/// (`RefusalIn::reason`). Every number is written out and the table is APPEND-ONLY: a code never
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
    /// rides the walk's exhausted refused piece in place of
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
    /// Index into the plane's record kinds.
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
    /// Index into the plane's record kinds.
    pub kind: u32,
    /// `RETENTION_AGE` |
    /// [`RETENTION_TERMINAL_ONLY`](crate::host_records::RETENTION_TERMINAL_ONLY).
    pub rule: u32,
}
