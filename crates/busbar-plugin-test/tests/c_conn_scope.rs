// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-CONN-SCOPE (ABI-MIN3-INTERFACE §14): Conns scoped to `(instance, chain)` (rounds 15, 16).
//!
//! Every arm runs in busbar-core-connector, beside `HostNeeds` and its harness (`need/tests/host.rs`: the
//! kernel's real `Binder` with frozen CHECK endpoints, a counting resolver and custody, a scripted `NeedIo`).
//! This crate has no `HostNeeds` and cannot build a `NeedOut`, and no production item is widened for a test
//! (SDK-SAFE-TEST-HOST), so the arms moved there (WBS rule 10: the owner's crate):
//!
//! - `conns_are_scoped_to_their_chain`: `busbar_core_connector::need::need_host::conns_are_scoped_to_their_chain`
//!   (another chain or instance is INVALID for WRITE, READ, STARTTLS and CLOSE; chain 0 never reaches a Need;
//!   release closes exactly the chain's conns; 10,000 chains on 16 threads each see only their own). The table rows run as
//!   `busbar_core_connector::need::table::tests`.
//! - `an_unclosed_conn_is_released_and_a_never_need_chain_makes_no_call`:
//!   `busbar_core_connector::need::need_host::an_unclosed_conn_is_released_and_a_never_need_chain_makes_no_call`.
