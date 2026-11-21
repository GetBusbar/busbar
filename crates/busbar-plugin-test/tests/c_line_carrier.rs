// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-LINE-CARRIER (ABI-MIN3-INTERFACE §14): The line carrier (§12.23).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "re-checked 2026-11-20: the carrier is served by the shipped binary and runs at dist/default tests/mcp_stdio_serve.rs (broken stdout ends the session, a stdin error is not EOF, governed and wrong-audience sessions refused, a budgeted session served then refused, per-call grant, shutdown, no plane claiming the carrier refuses), clause (e) at busbar::root::serve_lines::tests::the_one_line_plane_is_bound_and_two_are_refused_naming_both. Left: the byte comparison with plane-mcp 1.5.5 line transcripts, which are not in this tree (no golden cell under testing/shadow-oracle/golden/1.5.5 records a stdio line session); owner: plane-mcp P suite, or a card that brings the transcripts here"]
fn the_line_carrier() {
    todo!("blocked: serve_lines_over is pub(crate) in the busbar bin crate (root/serve_lines.rs) and needs a plane-mcp fixture; unreachable from busbar-plugin-test (C-LINE-CARRIER)")
}
