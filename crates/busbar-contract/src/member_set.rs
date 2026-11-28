// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MEMBER-SET KIND, in core's words: a MEMBER is one registration at a plane's declared member
//! path (`D_UPSTREAM_PATH`), a MEMBER SET is a named set of members at a declared set path
//! (`D_GROUP_PATH`). Which word an operator reads for either is the declaring plane's
//! ([`MemberSetWords`], stated as `D_METRIC_LABEL` `noun.*` slots); core's own default words are
//! [`MemberSetWords::CORE`]. The keys below are the kind-level keys every plane's member sets and
//! members are written with: core reads them for every plane alike and names no plane.
//!
//! PLUGIN INTERFACE: part of the seam a plugin builds against.

/// The four words an operator reads for a plane's member sets and members: in a refusal, an admin
/// view, a diagnostic. Plain `&'static` data so a [`crate::plane::PlaneDeclaration`] carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberSetWords {
    /// One member set (`noun.member_set`).
    pub set: &'static str,
    /// More than one member set (`noun.member_sets`).
    pub sets: &'static str,
    /// One member (`noun.member`).
    pub member: &'static str,
    /// More than one member (`noun.members`).
    pub members: &'static str,
}

impl MemberSetWords {
    /// Core's own words, for a plane that states none.
    pub const CORE: MemberSetWords = MemberSetWords {
        set: "member set",
        sets: "member sets",
        member: "member",
        members: "members",
    };
}

impl Default for MemberSetWords {
    fn default() -> Self {
        Self::CORE
    }
}

/// The key of a member set's member list.
pub const SET_MEMBERS_KEY: &str = "members";

/// The key one member names its registration by, beside the declaring plane's own member noun (an sdk
/// plane word).
pub use busbar_plugin_sdk::plane_words::MEMBER_NAME_KEY;

/// The key of one member's routing tier: a word (a label read by ordering hooks) or an unsigned
/// integer (a rung of the walk). An sdk plane word.
pub use busbar_plugin_sdk::plane_words::MEMBER_TIER_KEY;

/// The key of one member's relative weight in its set.
pub const MEMBER_WEIGHT_KEY: &str = "weight";

/// The key of one member's free-form tags.
pub const MEMBER_TAGS_KEY: &str = "tags";

/// The key of one member's (or one set's) per-attempt time-to-response-headers cap, in ms.
pub const MEMBER_ATTEMPT_TIMEOUT_KEY: &str = "attempt_timeout_ms";

/// The key a registration names the `providers:` entry it is served through by.
pub const MEMBER_PROVIDER_KEY: &str = "provider";

/// The keys a registration names its wire protocol by (the one 1.5.5 key; no 1.6-dev alias is kept).
pub const MEMBER_PROTOCOL_KEYS: &[&str] = &["protocol"];

/// The key a member set states that each member admits on its own grant.
pub const SET_MEMBER_GRANTED_KEY: &str = "member_granted";
