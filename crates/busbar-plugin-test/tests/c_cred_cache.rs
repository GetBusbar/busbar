// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-CRED-CACHE (ABI-MIN3-INTERFACE §14): The credential cache (§12.2; K2 + K3 + K6), arms (a)-(m). The auth-oauth
//! image arms are on #217.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "owner: crates/busbar boot arm + #217 images; re-checked 2026-11-20 (NO-SKIP-AUTH): the cache is live (crates/busbar root/min3_boot.rs builds the one CredCache for the native outbound bindings, busbar-kernel auth_bindings/native.rs; single-flight, refresh-ahead, failure window, cap and max-hold are unit-tested in custody/cred_tests.rs), so the end-to-end arms are a booted gateway's, built only by crates/busbar (a bin crate this crate cannot depend on); (h), (l) and (m) also need the auth-oauth and auth-header images (plugin repos)"]
fn credential_cache_core_arms() {
    todo!("owner: W1-K6 (C-CRED-CACHE)")
}
