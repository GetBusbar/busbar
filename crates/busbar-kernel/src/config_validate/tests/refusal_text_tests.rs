// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The open-relay refusal texts name the one chain that boots (`[anonymous]`): boot refuses an empty
//! chain on every plane, so no text may advise `auth: { chain: [] }`.

use super::OPEN_RELAY_REMEDY;
use crate::diagnostics::OPEN_RELAY_NO_AUTH;

#[test]
fn refusal_text_open_relay_remedy_names_the_anonymous_chain() {
    assert!(OPEN_RELAY_REMEDY.contains("auth: { chain: [anonymous] }"));
    assert!(OPEN_RELAY_REMEDY.contains("auth.role_bindings.anonymous"));
    assert!(!OPEN_RELAY_REMEDY.contains("chain: []"));
}

#[test]
fn refusal_text_open_relay_diagnostic_names_the_anonymous_chain() {
    for text in [OPEN_RELAY_NO_AUTH.summary, OPEN_RELAY_NO_AUTH.action] {
        assert!(text.contains("auth: { chain: [anonymous] }"), "{text}");
        assert!(!text.contains("chain: []"), "{text}");
    }
    assert!(OPEN_RELAY_NO_AUTH
        .action
        .contains("auth.role_bindings.anonymous"));
}
