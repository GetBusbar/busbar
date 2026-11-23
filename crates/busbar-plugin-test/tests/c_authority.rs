// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-AUTHORITY (ABI-MIN3-INTERFACE §14): An h2 request with `:authority` and no `host` reaches
//! `verify`/`verify_io` with `authority` set.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

#[test]
#[ignore = "owner: an HTTP transport image + an authority-verifying auth image (plugin repos); re-checked 2026-11-20 (NO-SKIP-AUTH): the kernel half is live (busbar-kernel inbound/native.rs captures the head's authority into ChargedRequestSnapshot, whose with_auth_input hands it to verify as AuthIn.authority), but which h2 field fills Head.authority is the h2 transport's decode, and the clause's signature verification over :authority is the auth image's: neither image is in this tree"]
fn an_h2_authority_reaches_verify() {
    todo!("owner: W1-K8B (C-AUTHORITY)")
}
