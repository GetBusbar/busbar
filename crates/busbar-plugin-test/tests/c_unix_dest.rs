// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-UNIX-DEST (ABI-MIN3-INTERFACE §14): `unix:` destinations (§12.1; C1 + K1). The store-mysql and store-valkey
//! arms run in their repos.
//!
//! Every arm runs in busbar-core-connector, beside `HostNeeds` and its harness (`need/tests/host.rs`: the
//! kernel's real `Binder` with frozen CHECK endpoints, a counting resolver and custody, a scripted `NeedIo`).
//! This crate has no `HostNeeds` and cannot build a `NeedOut`, and no production item is widened for a test
//! (SDK-SAFE-TEST-HOST), so the arms moved there (WBS rule 10: the owner's crate):
//!
//! - `unix_destinations`: `busbar_core_connector::need::need_host::unix_destinations` (rules (1) and (2) INVALID, (3) and (5) DENIED, the
//!   acceptance required, never a lookup, the dial names the path). Rules (1) to (3) alone run as
//!   `busbar_core_connector::need::unix::tests`.
