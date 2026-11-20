// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-UPSTREAM-AUTH (ABI-MIN3-INTERFACE §14): Upstream bindings (K1 + K6 + K8). The core arms are (d)-(h) and
//! (j)-(l). The image arms (a)-(c) and (i) need plane-mcp, plane-a2a, auth-header and auth-oauth images: owner
//! W2-SW-PLANE, filed on GetBusbar/busbar #217 (WBS delta 4).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "owner: W2-SW-PLANE (#217) + crates/busbar boot arm; re-checked 2026-11-20 (NO-SKIP-AUTH): the switch-over landed (bind_upstreams_for has its production caller, busbar-kernel upstreams/declared.rs; the core arms (d)-(h) are unit-tested in auth_bindings/tests.rs), so what is left is booted: (a)-(c), (i) and (l) need the plane-mcp, plane-a2a, auth-header and auth-oauth images (plugin repos), and (j)/(k) describe through a booted plane and auth instance, which only crates/busbar's composition root does (a bin crate this crate cannot depend on)"]
fn core_config_and_refusal_arms() {
    todo!("owner: W1-K8B (C-UPSTREAM-AUTH)")
}
