// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Which `attempt_timeout_ms` values members, member sets and member objects refuse.

use super::tests::judged;

#[test]
fn attempt_timeout_ms_refuses_zero_and_non_integer_values() {
    for bad in ["0", "-5", "\"250\"", "true", "12.5"] {
        let member_refused = judged(&format!(
            "decisions:\n  models:\n    a: {{url: \"https://up.example/x\", attempt_timeout_ms: {bad}}}\n"
        ));
        assert!(
            member_refused
                .iter()
                .any(|r| r.contains("BUSBAR-3129") && r.contains("attempt_timeout_ms")),
            "member attempt_timeout_ms={bad} must be refused, got {member_refused:?}"
        );

        let set_refused = judged(&format!(
            "decisions:\n  s: {{attempt_timeout_ms: {bad}, members: [a]}}\n"
        ));
        assert!(
            set_refused
                .iter()
                .any(|r| r.contains("BUSBAR-3105") && r.contains("attempt_timeout_ms")),
            "set attempt_timeout_ms={bad} must be refused, got {set_refused:?}"
        );

        let override_refused = judged(&format!(
            "decisions:\n  s: {{members: [{{name: a, attempt_timeout_ms: {bad}}}]}}\n"
        ));
        assert!(
            override_refused
                .iter()
                .any(|r| r.contains("BUSBAR-3105") && r.contains("attempt_timeout_ms")),
            "member object attempt_timeout_ms={bad} must be refused, got {override_refused:?}"
        );
    }

    for good in ["250", "null"] {
        let ok = judged(&format!(
            "decisions:\n  models:\n    a: {{url: \"https://up.example/x\", attempt_timeout_ms: {good}}}\n\
             \x20 s: {{attempt_timeout_ms: {good}, members: [{{name: a, attempt_timeout_ms: {good}}}]}}\n"
        ));
        assert!(
            !ok.iter().any(|r| r.contains("attempt_timeout_ms")),
            "attempt_timeout_ms={good} must be accepted, got {ok:?}"
        );
    }
}
