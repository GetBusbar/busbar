// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-DIALECT-AUTH (ABI-MIN3-INTERFACE §14), now over D_PROTOCOL_AUTH: a plane states, per protocol word, the
//! outbound binding `{style, settings}` a keyed provider entry speaking it takes when it states no `auth:`, and
//! core binds it opaque (§12.18). The retired D_DIALECT_AUTH rows are refused by the loader
//! (plugin-loader adapters/tests/retired_items.rs). The plane arms run in their repos.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "owner: plane-llm image (plugin repo) + crates/busbar boot arm: the binding rules are unit-tested in busbar-kernel auth_bindings/tests.rs, the decode in crates/busbar root/min3_provider_plan.rs, every linked plane's items in root/tests/linked_dialect_rows.rs and the 1.5.5 parity in root/tests/protocol_auth_parity.rs; the arms left are booted ones over a plane stating D_PROTOCOL_AUTH, which need the plane-llm image and crates/busbar's composition root (a bin crate this crate cannot depend on)"]
fn dialect_auth_core_arms() {
    todo!("owner: W1-K6 (C-DIALECT-AUTH over D_PROTOCOL_AUTH)")
}
