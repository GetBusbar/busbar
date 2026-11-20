// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-MCP-TASKS (ABI-MIN3-INTERFACE §14): The two-replica arm (round 20). Arms (a)-(f) need the plane-mcp image:
//! GetBusbar/busbar #217 (WBS delta 4). The two-process harness stays here.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "re-checked 2026-11-20: two gateway processes need one cluster-shared store. The linked store is memory (per process); dist/default dev-dependencies carry store-sqlite and store-postgres (dist/default/Cargo.toml:427-428) but the only shared one, store-postgres, needs a server (dist/default/tests/store_boots_through_min3.rs:265 is ignored for BUSBAR_TEST_POSTGRES_URL; CI provides none), and sharing one store-sqlite file between two processes is no documented mode of that plugin. Unblocks with a PostgreSQL service in the engine CI test job (owner: CI); then the arm boots two nodes over it with plane-mcp and a tool member"]
fn two_gateways_over_one_store_harness() {
    todo!("owner: W1-K8A (C-MCP-TASKS)")
}
