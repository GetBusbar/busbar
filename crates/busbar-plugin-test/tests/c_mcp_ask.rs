// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-MCP-ASK (ABI-MIN3-INTERFACE §14): Random-id STORE/LOOKUP/COMMIT request state (§12.11). The plane-mcp arm
//! runs in its repo.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "re-checked 2026-11-20, time-boxed in NO-SKIP-MIN3-g3, not an image gap: the shipped binary links plane-mcp aca323b with its ask (plane-mcp/src/ask.rs, elicitation and sampling at call.rs:1636) and dist/default has a booted MCP harness (tests/e2e_mcp_grant.rs: loopback TLS tool server, approved tools, 2026-07-28 client). The arm still needs a tool server double that answers a tools/call with an input request, a client that answers it in a second request, and an observation of the random-id request state (STORE then LOOKUP and COMMIT, IF §12.11) across the two; owner: W1-K10 follow-up card"]
fn mcp_ask_core_arms() {
    todo!("owner: W1-K10 (C-MCP-ASK)")
}
