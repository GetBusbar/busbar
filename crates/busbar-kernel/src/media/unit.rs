// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A media session is a unit of its route like any other (pm GENERIC-UNITS): admitted, metered, limited and
//! audited under the same rules. Core decides here, kind-generic: how long a held media session may last at the
//! latest (the plane's stated session ceiling, D_SESSION_CEILING_S, else core's held-session bound), the words its
//! end is audited with (`media_session_closed`: route, reason, whole seconds, never any description content), and
//! that a caller who is not a verified principal never reaches a carrier (D-ANON-MINT-NO-DIAL).
//!
//! The unit stays in flight (its `concurrent` slot, its holds) for as long as its session holds a bridge: the
//! held-session loop (`plane_driver::port_carrier`) closes every bridge, with why, before the session's end
//! settles the unit.

use std::time::{Duration, Instant};

use busbar_plugin_sdk::plane::{
    END_BUDGET_EXHAUSTED, END_DEADLINE, END_DRAINING, END_POLICY_BLOCKED, END_REVOKED,
};

use super::DatagramBridge;

/// The audit action of a media session core opened (an accepted offer, a dialled leg), on the session's books
/// (`Books::audit_now` of the plane driver: on the kernel's audit chain at once, while the session lasts).
pub const MEDIA_SESSION_OPENED: &str = "media_session_opened";

/// The audit action of a media session core refused before any carrier opened it (an undeclared route, a caller
/// that may not cause one, a dial its checks refused), on the session's books like its end.
pub const MEDIA_SESSION_REFUSED: &str = "media_session_refused";

/// The audit action of a media session's end, on the kernel's audit chain beside `media_session_opened` and
/// `media_session_refused`.
pub const MEDIA_SESSION_CLOSED: &str = "media_session_closed";

/// Why a media session ended: one static word per cause, the `reason` of its `media_session_closed` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaEnd {
    /// The session closed itself: the far end went away, or the transport ended it (its own liveness rule).
    Closed,
    /// The plane's stated session ceiling (D_SESSION_CEILING_S) passed.
    Ceiling,
    /// Core's bound on a held session passed (the plane states no nearer ceiling).
    HeldMax,
    /// The held session's DETACH ttl passed.
    Deadline,
    /// The unit's budget was exhausted (a running checkpoint cut it).
    Budget,
    /// Core ended the request: its key was revoked, disabled, rotated or expired.
    Revoked,
    /// The node is draining.
    Draining,
    /// An output gate refused what the session stated it hands the client (fail closed).
    Policy,
    /// The client side went away.
    ClientGone,
    /// The plane finished, or the held session ended with the bridge still held.
    Ended,
    /// The session failed (the plane failed or broke a rule, or a write to its leg failed).
    Failed,
}

impl MediaEnd {
    /// The reason word of the audit row.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Ceiling => "ceiling",
            Self::HeldMax => "held_max",
            Self::Deadline => "deadline",
            Self::Budget => "budget",
            Self::Revoked => "revoked",
            Self::Draining => "draining",
            Self::Policy => "policy",
            Self::ClientGone => "client_gone",
            Self::Ended => "ended",
            Self::Failed => "failed",
        }
    }

    /// The end of a core-requested ending (`EndingRec.reason`, END_*).
    #[must_use]
    pub const fn of_core_end(reason: u32) -> Self {
        match reason {
            END_BUDGET_EXHAUSTED => Self::Budget,
            END_DRAINING => Self::Draining,
            END_REVOKED => Self::Revoked,
            END_DEADLINE => Self::Deadline,
            END_POLICY_BLOCKED => Self::Policy,
            _ => Self::Ended,
        }
    }
}

/// The resource text of one `media_session_closed` row: the route, the reason word and how long the session
/// lasted in whole seconds. Nothing of either side's description is ever written.
#[cold]
#[must_use]
pub fn closed_resource(route: u32, end: MediaEnd, lasted: Duration) -> String {
    format!(
        "route={route} reason={} duration_s={}",
        end.word(),
        lasted.as_secs()
    )
}

/// The resource text of one `media_session_opened` row: the route, and the exchange the session is held under.
/// Nothing of either side's description is ever written.
#[cold]
#[must_use]
pub fn opened_resource(route: u32, exchange: u32) -> String {
    format!("route={route} exchange={exchange}")
}

/// The resource text of one `media_session_refused` row: the route and core's static why (never a value of the
/// request or of either side's description).
#[cold]
#[must_use]
pub fn refused_resource(route: u32, why: &'static str) -> String {
    format!("route={route} why={why}")
}

/// The audit action of a session that answered its caller first and whose walk after the response served no
/// member (MEDIA-ANSWER-FIRST R5), on the unit's books beside its media rows. Its ending stays core's generic one
/// (END_BUDGET_EXHAUSTED for money, END_POLICY_BLOCKED otherwise); the row says what refused the walk.
pub const MEDIA_SESSION_WALK_FAILED: &str = "media_session_walk_failed";

/// What refused a walk after the response: one static word per cause, the `cause` of its
/// `media_session_walk_failed` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkFailed {
    /// The walk found no member to try.
    NoCandidate,
    /// The members it found refused or failed it (a member's admission or quota, a failed send, or a member
    /// the caller holds no connection to).
    MemberRefused,
    /// The unit's money refused the walk.
    MoneyRefused,
    /// An output gate refused what the member answered.
    OutputGate,
    /// The route's hooks: core has no stage to show them a walk after the response.
    Hooks,
}

impl WalkFailed {
    /// The cause word of the audit row.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::NoCandidate => "no_candidate",
            Self::MemberRefused => "member_refused",
            Self::MoneyRefused => "money_refused",
            Self::OutputGate => "output_gate",
            Self::Hooks => "hooks",
        }
    }

    /// The cause of a walk that ran out of members: `code` is the refusal it ended with, `attempts` how many
    /// members it tried. The money's refusal is money; a walk that tried none and ended with no route found no
    /// candidate; anything else is the members' refusal.
    #[must_use]
    pub const fn of_exhausted(code: u32, attempts: u32) -> Self {
        use busbar_plugin_sdk::fail::refused::{R_BUDGET, R_NO_ROUTE};
        if code == R_BUDGET {
            Self::MoneyRefused
        } else if attempts == 0 && code == R_NO_ROUTE {
            Self::NoCandidate
        } else {
            Self::MemberRefused
        }
    }
}

/// The resource text of one `media_session_walk_failed` row: the route and the cause word (never a value of the
/// request, of a member or of either side's description).
#[cold]
#[must_use]
pub fn walk_failed_resource(route: u32, cause: WalkFailed) -> String {
    format!("route={route} cause={}", cause.word())
}

/// When a media session opened at `opened` ends at the latest: `ceiling_s` (the plane's stated session ceiling,
/// `0` = it states none) after it opened, unless `held_max` after `held_from` comes first. The end is the cause
/// that bound comes from.
#[must_use]
pub fn media_bound(
    opened: Instant,
    ceiling_s: u64,
    held_from: Instant,
    held_max: Duration,
) -> (Instant, MediaEnd) {
    let held = held_from + held_max;
    let ceiling = (ceiling_s != 0)
        .then(|| opened.checked_add(Duration::from_secs(ceiling_s)))
        .flatten();
    match ceiling {
        Some(at) if at < held => (at, MediaEnd::Ceiling),
        _ => (held, MediaEnd::HeldMax),
    }
}

/// D-ANON-MINT-NO-DIAL: whether a session's caller may cause a media session (an accept or a dial). Only a
/// verified principal that is not the anonymous one every caller of an open chain shares; a session with no
/// principal at all is anonymous too. Anything else never reaches a carrier.
#[must_use]
pub const fn caller_may_reach_carrier(verified: bool, anonymous: bool) -> bool {
    verified && !anonymous
}

impl DatagramBridge {
    /// Core ends the media session now (a ceiling, a budget, a revocation, an output gate): the leg is closed
    /// before the bridge is let go, so no more media flows.
    pub fn close(&self) {
        self.leg.close();
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests {
    use super::*;

    #[test]
    fn the_closed_row_names_the_route_the_reason_and_whole_seconds_only() {
        assert_eq!(
            closed_resource(7, MediaEnd::Ceiling, Duration::from_millis(61_900)),
            "route=7 reason=ceiling duration_s=61"
        );
    }

    #[test]
    fn the_opened_and_refused_rows_name_the_route_and_static_words_only() {
        assert_eq!(opened_resource(7, 4), "route=7 exchange=4");
        assert_eq!(
            refused_resource(7, "the route holds no media declaration"),
            "route=7 why=the route holds no media declaration"
        );
    }

    #[test]
    fn the_nearer_of_the_ceiling_and_the_held_bound_ends_the_session() {
        let now = Instant::now();
        let hour = Duration::from_secs(3600);
        assert_eq!(
            media_bound(now, 30, now, hour),
            (now + Duration::from_secs(30), MediaEnd::Ceiling)
        );
        assert_eq!(
            media_bound(now, 0, now, hour),
            (now + hour, MediaEnd::HeldMax)
        );
        assert_eq!(
            media_bound(now, 7200, now, hour),
            (now + hour, MediaEnd::HeldMax)
        );
    }

    #[test]
    fn only_a_verified_principal_that_is_not_anonymous_reaches_a_carrier() {
        assert!(caller_may_reach_carrier(true, false));
        assert!(!caller_may_reach_carrier(true, true));
        assert!(!caller_may_reach_carrier(false, false));
        assert!(!caller_may_reach_carrier(false, true));
    }
}
