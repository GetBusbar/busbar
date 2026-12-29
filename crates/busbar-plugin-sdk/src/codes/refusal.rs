// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wire refusal reason codes (`RefusalIn::reason`) crossing the plane ABI.

/// Append-only wire refusal codes (`RefusalIn::reason`); existing numbers never change meaning.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalCode {
    InFlightCap = 0,
    CursorBudget = 1,
    CredentialBudget = 2,
    SessionBudget = 3,
    SpillBudget = 4,
    ScratchExhausted = 5,
    RateLimited = 6,
    BodyTooLarge = 7,
    OpenSlotBusy = 8,
    DecodeFailed = 9,
    SchemeNotDeclared = 10,
    SessionUnbound = 11,
    Unauthenticated = 12,
    ChallengeExhausted = 13,
    Revoked = 14,
    ScopeDenied = 15,
    /// Caller's grant does not cover the named member set.
    MemberSetNotPermitted = 16,
    NoRate = 17,
    HookVeto = 18,
    NoDestination = 19,
    OverBudget = 20,
    GroupFrozen = 21,
    Unpriced = 22,
    OverdraftCeiling = 23,
    StaleSlice = 24,
    DurabilityUnavailable = 25,
    TierMismatch = 26,
    Replayed = 27,
    InFlight = 28,
    DestinationBudgetExhausted = 29,
    BreakerOpen = 30,
    DestinationUnreachable = 31,
    MeterDisputed = 32,
    HandoffMismatch = 33,
    PlanePanic = 34,
    TaskLost = 35,
    Stalled = 36,
    SecretPlaceholder = 37,
    Drain = 38,
    Superseded = 39,
    ClientGone = 40,
    DeadlineExceeded = 41,
    Untrusted = 42,
    CredentialUnavailable = 43,
    MethodNotAllowed = 44,
    Internal = 45,
    /// Kernel-to-plane only: walk exhausted with no request sent (replaces `BreakerOpen` when nothing left).
    UnsentNoAttempt = 46,
    /// Nothing sent: member has no route on this node.
    UnsentNoRoute = 47,
    /// Nothing sent: upstream request named an unbound need.
    UnsentNeedUnbound = 48,
    /// Nothing sent: upstream target is not a path.
    UnsentTargetNotPath = 49,
    /// Nothing sent: upstream header field name is not an RFC 9110 token.
    UnsentFieldName = 50,
    /// Nothing sent: dispatch could not be recorded before dialing.
    UnsentUnrecorded = 51,
    /// Nothing sent: member auth call returned no fields.
    UnsentAuthFailed = 52,
    /// Nothing sent: connection table refused to open the attempt.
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

    /// True if this code indicates walk exhaustion with no request sent (`Unsent*`).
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
