// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-WORK-RECOVERY (ABI-MIN3-INTERFACE §14): Durable paid work and its recovery (§12.24).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "re-checked 2026-11-20, time-boxed in NO-SKIP-MIN3-g3: the scheduler and custody are in tree (busbar root min3_boot recover_ports, kernel off_path/serve.rs recover_work, plane_driver port_work_tests WORK custody) and a durable store can be dropped into a dist/default test (store-sqlite dev-dependency, dist/default/Cargo.toml:427; tests/store_boots_through_min3.rs boots it). The end-to-end arm (create only after WORK_OPEN, restart, scan delivers RQ_RECOVERY with the original identity, one upstream create, no re-poll, revoked principal, 404 on the data listener, the pinned BBPOLL01 row) needs a linked plane that opens WORK and a far end that holds a long create; not written in the time box. Owner: W1-K8A follow-up card"]
fn durable_work_recovery() {
    todo!("owner: W1-K8A (C-WORK-RECOVERY)")
}
