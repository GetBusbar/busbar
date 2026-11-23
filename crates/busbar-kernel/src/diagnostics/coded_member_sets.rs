// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MEMBER-SET REFUSALS' CONSTRUCTORS, in kind-level names: `coded::member_set_*(detail)`, each
//! bound to the same catalogue code (BUSBAR-3105..=3111) and the same `{detail}` template as the
//! older constructors of those codes, so a message reads byte for byte the same whichever is called.
//! The caller formats `detail` with the declaring plane's own words (`MemberSetWords`). Re-exported
//! under [`super::coded`].

use busbar_contract::diagnostic::Coded;

/// The code's operator message: its catalogue row's `{detail}` template, filled.
fn by_code(code: u16, detail: impl ::core::fmt::Display) -> Coded {
    super::Catalogue::NEUTRAL
        .by_code(code)
        .expect("BUSBAR-3105..=3111 are built-in catalogue rows")
        .coded(detail)
}

/// BUSBAR-3105: a member set's member list is invalid.
#[cold]
#[must_use]
pub fn member_set_members_invalid(detail: impl ::core::fmt::Display) -> Coded {
    by_code(3105, detail)
}

/// BUSBAR-3106: a member set's failover block is invalid.
#[cold]
#[must_use]
pub fn member_set_failover_invalid(detail: impl ::core::fmt::Display) -> Coded {
    by_code(3106, detail)
}

/// BUSBAR-3107: a member set's on_exhausted block is invalid.
#[cold]
#[must_use]
pub fn member_set_on_exhausted_invalid(detail: impl ::core::fmt::Display) -> Coded {
    by_code(3107, detail)
}

/// BUSBAR-3108: a member set's affinity header name is invalid.
#[cold]
#[must_use]
pub fn member_set_affinity_invalid(detail: impl ::core::fmt::Display) -> Coded {
    by_code(3108, detail)
}

/// BUSBAR-3109: member sets' on_exhausted fallbacks form a cycle.
#[cold]
#[must_use]
pub fn member_set_fallback_cycle(detail: impl ::core::fmt::Display) -> Coded {
    by_code(3109, detail)
}

/// BUSBAR-3110: a member set's circuit-breaker settings are invalid.
#[cold]
#[must_use]
pub fn member_set_breaker_invalid(detail: impl ::core::fmt::Display) -> Coded {
    by_code(3110, detail)
}

/// BUSBAR-3111: a member set's hook list is invalid.
#[cold]
#[must_use]
pub fn member_set_hooks_invalid(detail: impl ::core::fmt::Display) -> Coded {
    by_code(3111, detail)
}

#[cfg(test)]
mod tests {
    use super::super::coded;

    #[test]
    fn each_member_set_constructor_reports_its_code_and_the_detail_as_written() {
        let built = [
            (
                coded::member_set_members_invalid("convoy 'c' names no truck"),
                3105,
            ),
            (
                coded::member_set_failover_invalid("convoy 'c' budget"),
                3106,
            ),
            (
                coded::member_set_on_exhausted_invalid("convoy 'c' fallback"),
                3107,
            ),
            (
                coded::member_set_affinity_invalid("convoy 'c' header"),
                3108,
            ),
            (coded::member_set_fallback_cycle("c -> d -> c"), 3109),
            (
                coded::member_set_breaker_invalid("convoy 'c' cooldown"),
                3110,
            ),
            (coded::member_set_hooks_invalid("convoy 'c' hook"), 3111),
        ];
        for (message, code) in built {
            assert_eq!(message.code(), code);
            let text = message.to_string();
            assert!(
                text.starts_with(&format!("BUSBAR-{code}: ")),
                "{text} carries its code first"
            );
        }
    }
}
