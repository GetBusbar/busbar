// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-KEY-CARRIERS (ABI-MIN3-INTERFACE §14): KEY_CARRIERS (§12.8).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "owner: auth-header image (plugin repo) + crates/busbar boot arm; re-checked 2026-11-20 (NO-SKIP-AUTH): the live request path is the native data chain (busbar-kernel auth/native_chain.rs reads config's KeyCarriers, the core arm is busbar-kernel issued/tests.rs a_key_is_read_from_the_first_carrier_in_order); the end-to-end arm is a booted gateway with auth-header outbound-only, which needs that plugin image and crates/busbar's composition root (a bin crate this crate cannot depend on)"]
fn key_carriers() {
    todo!("blocked: end-to-end arm needs the gateway request path with auth-header outbound-only; core arm is covered by busbar-kernel issued/tests.rs a_key_is_read_from_the_first_carrier_in_order (C-KEY-CARRIERS)")
}
