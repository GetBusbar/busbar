// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::hook_wire::reply::{sanitize_reject_message, REJECT_MESSAGE_MAX_CHARS};

#[test]
fn an_over_cap_reject_message_is_cut_with_nothing_added() {
    let long = "x".repeat(1000);
    assert_eq!(
        sanitize_reject_message(&long),
        "x".repeat(REJECT_MESSAGE_MAX_CHARS),
        "1.5.5 cuts the message at the cap and appends no marker"
    );
}

#[test]
fn a_message_at_the_cap_is_unchanged() {
    let exact = "y".repeat(REJECT_MESSAGE_MAX_CHARS);
    assert_eq!(sanitize_reject_message(&exact), exact);
}
