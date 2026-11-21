// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-PLANE-ADMIN (ABI-MIN3-INTERFACE §14): Plane admin verbs on `admin_listen` with scopes, 404 on the data
//! listener, openapi equal to 1.5.5's (§12.11).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "re-checked 2026-11-20: contract conflict, needs an owner ruling. The arm is pinned to ruling A-1 (plane admin verbs only at /api/v1/admin/kinds/<kind>/instances/<instance>/ops/..., 1.5.5 absolute paths 404), but the product serves each plane admin verb at the absolute path the plane declares (crates/busbar-core-admin/src/v1/json/mod.rs:255-268 plane_serve_or_not_found via busbar-kernel plane_driver/port_admin.rs:58 serves), docs/admin-api.md:641-642 document POST /agents/{name}/connect and /{term}/{name}/approve, and dist/default/tests/e2e_a2a_served.rs and e2e_push_delivery.rs call /api/v1/admin/agents/{name}/connect; no A-1 text is in tree or in the PM rulings. The openapi clause has no 1.5.5 counterpart either: testing/shadow-oracle/fixtures/openapi-1.5.5.json lists no plane admin path. Owner: the PM (OWNER-PACK row: which admin path contract stands)"]
fn admin_verbs_on_admin_listen() {
    todo!("owner: W1-K8C (C-PLANE-ADMIN)")
}
