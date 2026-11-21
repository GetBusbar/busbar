// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `keys` arm's own refusals. The chain walk itself (config order, the first identification
//! wins, a rejection stops it, an all-pass chain denies) is `NativeChain`'s, pinned in
//! `chain_policy_tests.rs` and the plugin-test verdict-cache cases (BA-F-9: one walk).

use super::*;

#[test]
fn the_keys_arm_refuses_an_empty_or_unverifiable_credential() {
    assert_eq!(
        keys_arm_verdict(None, Some(""), 1_000, None),
        ChainVerdict::Denied
    );
    assert_eq!(
        keys_arm_verdict(None, None, 1_000, None),
        ChainVerdict::Denied
    );
    assert_eq!(
        keys_arm_verdict(None, Some("vk-token"), 1_000, None),
        ChainVerdict::Denied,
        "no key store, no verified key"
    );
}
