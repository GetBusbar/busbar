// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ISSUED-SHAPE (ABI-MIN3-INTERFACE §14): D_ISSUED_SHAPE describe rules, `IssuedShapes`, minting and
//! `NameConflict` (L5 + K6). The auth-sigv4 arm runs in its repo.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "owner: W1-K6 (real gap, re-checked 2026-11-20 by NO-SKIP-AUTH) + auth-sigv4 image: minting an issued credential is not wired to D_ISSUED_SHAPE. plugin-loader Registry::issued_shapes and busbar-kernel IssuedShapes::new have no production caller, core-admin keys.rs issued_shape is uncalled, and the mint reads app.auth.issued_credential(), which is None on every build since the plugin auth axis was deleted (busbar-kernel off_path/auth/chain.rs build_on), so `issue: [<kind>]` is always refused. The fix wires the boot's IssuedShapes (crates/busbar) into the mint; the arm then also needs the auth-sigv4 image (plugin repo) for its verify clause"]
fn issued_shapes_and_minting() {
    todo!("blocked: arm needs the auth-sigv4 image and core-admin issue_aws_credential minting over a Registry (no sigv4 fixture here); kernel issued/tests.rs covers IssuedShapes::get and for_issuing (C-ISSUED-SHAPE)")
}
