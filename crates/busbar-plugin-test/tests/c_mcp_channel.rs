// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-MCP-CHANNEL (ABI-MIN3-INTERFACE §14): DemuxRec, MSG_ASK and DX_* delivery on shared channels (round 18). The
//! plane-mcp arm runs in its repo.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "re-checked 2026-11-20, time-boxed in NO-SKIP-MIN3-g3: not blocked by an image (the engine runs and frames stdio members itself, dist/default/Cargo.toml:421, and plane-mcp aca323b is linked; mcp_stdio_serve.rs boots it). Core side stays covered in busbar-kernel (channels/carrier_tests.rs ask routing, fallback and broadcast; channels/tests.rs signal fan-out and MAX_FANOUT; plane_driver/tests/port_channels_tests.rs demux decode). The booted arm needs a stdio member and a legacy-SSE member double, three DETACHed caller sessions relaying P_SIGNAL|P_TEXT, and decode FAULT cases; owner: W1-K8A follow-up card"]
fn demux_ask_and_broadcast_core_arms() {
    todo!("owner: W1-K8A (C-MCP-CHANNEL)")
}
