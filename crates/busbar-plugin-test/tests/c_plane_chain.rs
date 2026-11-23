// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-PLANE-CHAIN (ABI-MIN3-INTERFACE §14): LK_CHAIN appends, paged lookups and break detection (K5 + K8). The
//! plane P arms run in their repos.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "re-checked 2026-11-20, time-boxed in NO-SKIP-MIN3-g3: not blocked. The K5 half runs as busbar_kernel::plugin_records::tests (chain append, page reads, tamper and missing-tail breaks, TTL clamp). The K8 half (STORE/LOOKUP LK_CHAIN through the plane port: busbar-kernel plane_driver/port_intents.rs:1197 chain state on a LOOKUP, :2233 and :2315 the LK_CHAIN store paths, no test in plane_driver/tests names LK_CHAIN) can run as a port_intents test over the memory CoreStore: 1,000 appends read in pages of 100, ttl_s != 0 refused, LK_CHAIN inside a COMMIT refused. another plane's health is that plane's own arm. Owner: W1-K8A follow-up card"]
fn chain_appends_lookups_and_breaks() {
    todo!("owner: W1-K8A (C-PLANE-CHAIN)")
}
