// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-DIALECT-AUTH (ABI-MIN3-INTERFACE §14): D_DIALECT_AUTH templates and per-dialect bindings (§12.18; rounds 14,
//! 15, 17). The plane arms run in their repos.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "owner: plane-llm image (plugin repo, W2-SW-PLANE) + crates/busbar boot arm; re-checked 2026-11-20 (NO-SKIP-AUTH): the switch-over landed (bind_providers has its production callers, crates/busbar root/min3_boot.rs and root/min3_provider_plan.rs; the decode and the binding rules are unit-tested in plugin-loader and busbar-kernel auth_bindings/tests.rs), so the arms left are booted ones over a plane declaring D_DIALECT_AUTH, which need the plane-llm image and crates/busbar's composition root (a bin crate this crate cannot depend on)"]
fn dialect_auth_core_arms() {
    todo!("owner: W1-K6 (C-DIALECT-AUTH)")
}
