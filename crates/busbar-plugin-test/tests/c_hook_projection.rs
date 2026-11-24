// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-HOOK-PROJECTION (ABI-MIN3-INTERFACE §14): Hook views from a golden 1.5.5 decision; S_STAGE and S_STAGE_MEMBER
//! (round 17). The hook-webrequest golden runs in its repo.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "re-checked 2026-11-20, time-boxed in NO-SKIP-MIN3-g3: no longer blocked. Hooks open through the MIN-3 Registry at boot (crates/busbar/src/root/min3_boot.rs:1205 open_hook_reserved), the webrequest image is dropped into dist/default tests (BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB, tests/e2e_webrequest_hook_serves.rs), and the 1.5.5 golden decisions are in tree (testing/shadow-oracle/golden/1.5.5/cells/webrequest__gate__*.json and hooks__hooked-pool__*_hooks-webrequest.json record the body the gate received). The arm reproduces that deployment (pool cap-pool, model m-cap, group oracle) and compares the gate body byte for byte after the cells placeholders, plus S_STAGE/S_STAGE_MEMBER and the hook-ranking clause; owner: W1-K8 follow-up card"]
fn hook_views_round_trip_the_golden_decision() {
    todo!("blocked: the view builder (plugin-loader hook_door/port.rs C_HAS_* and S_STAGE* code) is private to HookDoor; encoding is unit-tested in plugin-loader encode/hook.rs; the hook-webrequest golden runs in its repo (C-HOOK-PROJECTION)")
}
