// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MEMBER-SET REFUSALS' CONSTRUCTORS, in kind-level names: `coded::member_set_*(detail)`, each
//! the catalogue constructor of its code (BUSBAR-3105..=3111, `coded::config_member_set_*`), so a
//! message reads byte for byte the same whichever is called.
//! The caller formats `detail` with the declaring plane's own words (`MemberSetWords`). Re-exported
//! under [`super::coded`].

use busbar_contract::diagnostic::Coded;

/// BUSBAR-3105: a member set's member list is invalid.
#[cold]
#[must_use]
pub fn member_set_members_invalid(detail: impl ::core::fmt::Display) -> Coded {
    super::coded::config_member_set_members_invalid(detail)
}

/// BUSBAR-3106: a member set's failover block is invalid.
#[cold]
#[must_use]
pub fn member_set_failover_invalid(detail: impl ::core::fmt::Display) -> Coded {
    super::coded::config_member_set_failover_invalid(detail)
}

/// BUSBAR-3107: a member set's on_exhausted block is invalid.
#[cold]
#[must_use]
pub fn member_set_on_exhausted_invalid(detail: impl ::core::fmt::Display) -> Coded {
    super::coded::config_member_set_on_exhausted_invalid(detail)
}

/// BUSBAR-3108: a member set's affinity header name is invalid.
#[cold]
#[must_use]
pub fn member_set_affinity_invalid(detail: impl ::core::fmt::Display) -> Coded {
    super::coded::config_member_set_affinity_invalid(detail)
}

/// BUSBAR-3109: member sets' on_exhausted fallbacks form a cycle.
#[cold]
#[must_use]
pub fn member_set_fallback_cycle(detail: impl ::core::fmt::Display) -> Coded {
    super::coded::config_member_set_fallback_cycle(detail)
}

/// BUSBAR-3110: a member set's circuit-breaker settings are invalid.
#[cold]
#[must_use]
pub fn member_set_breaker_invalid(detail: impl ::core::fmt::Display) -> Coded {
    super::coded::config_member_set_breaker_invalid(detail)
}

/// BUSBAR-3111: a member set's hook list is invalid.
#[cold]
#[must_use]
pub fn member_set_hooks_invalid(detail: impl ::core::fmt::Display) -> Coded {
    super::coded::config_member_set_hooks_invalid(detail)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests {
    use super::super::coded;

    #[test]
    fn each_member_set_constructor_reports_its_code_and_the_detail_as_written() {
        let built = [
            (
                coded::member_set_members_invalid("convoy 'c' names no truck"),
                3105,
                "convoy 'c' names no truck",
            ),
            (
                coded::member_set_failover_invalid("convoy 'c' budget"),
                3106,
                "convoy 'c' budget",
            ),
            (
                coded::member_set_on_exhausted_invalid("convoy 'c' fallback"),
                3107,
                "convoy 'c' fallback",
            ),
            (
                coded::member_set_affinity_invalid("convoy 'c' header"),
                3108,
                "convoy 'c' header",
            ),
            (
                coded::member_set_fallback_cycle("c -> d -> c"),
                3109,
                "c -> d -> c",
            ),
            (
                coded::member_set_breaker_invalid("convoy 'c' cooldown"),
                3110,
                "convoy 'c' cooldown",
            ),
            (
                coded::member_set_hooks_invalid("convoy 'c' hook"),
                3111,
                "convoy 'c' hook",
            ),
        ];
        for (message, code, detail) in built {
            assert_eq!(message.detail(), detail);
            assert_eq!(message.code(), code);
            let text = message.to_string();
            assert!(
                text.starts_with(&format!("BUSBAR-{code}: ")),
                "{text} carries its code first"
            );
        }
    }

    /// PLUGIN-FAULT-POLICY N3 point 6: `plugins.breakers.<instance>` refusals reuse BUSBAR-3110, so
    /// the code's published page (summary and action) says so and names the block, its one-hour
    /// ceiling and the instance-name refusals: an operator who reads the page for a plugin refusal
    /// finds the key they wrote.
    #[test]
    fn the_breaker_code_page_names_the_plugin_breaker_block() {
        let page = &super::super::CONFIG_MEMBER_SET_BREAKER_INVALID;
        assert_eq!(page.code, 3110);
        for (field, text) in [("summary", page.summary), ("action", page.action)] {
            assert!(
                text.contains("plugins.breakers.<instance>"),
                "BUSBAR-3110 {field} names the plugin block: {text}"
            );
        }
        for words in ["3600", "two kinds", "no configured plugin instance"] {
            assert!(
                page.summary.contains(words),
                "BUSBAR-3110 summary states `{words}`: {}",
                page.summary
            );
        }
    }
}
