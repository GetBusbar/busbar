// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WIRE REFUSAL CODES, a host-side table: the number the kernel hands a plane for a refusal
//! reason, beside the reason vocabulary it is derived from ([`ReasonCode`](super::ReasonCode)).
//!
//! The table is core's own, not an item of the plane ABI module (`plane::codes`): its words are the
//! kernel's reasons and the walk's `Unsent*` exhaustions, which core alone decides (INTERFACE-MOVE
//! row 5, designer 1: "moving the two host-side refusal codes out of the plane ABI module: yes; no
//! rename").

/// THE WIRE REFUSAL CODES: a refusal reason as it crosses the plane ABI
/// (`RefusalIn::reason`). Every number is written out and the table is APPEND-ONLY: a code never
/// changes meaning, and a reason the kernel's vocabulary gains takes the next number here. The
/// kernel's vocabulary maps to and from it (`reason_code`,
/// [`reason_of`](crate::plane::codes::reason_of)) by name, derived from its one table
/// (`caps::ReasonCode`), so a new reason cannot be left off. This crate's tests pin every code to
/// its word.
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
    /// over. It is no reason the kernel's vocabulary holds:
    /// [`reason_of`](crate::plane::codes::reason_of) decodes it to nothing, and a plane never
    /// states it.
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
