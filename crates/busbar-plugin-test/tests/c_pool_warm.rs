// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-POOL-WARM (ABI-MIN3-INTERFACE §14): 1,000 sequential OPEN -> CLOSE(REUSABLE) on one dest: one DNS lookup, one
//! guard check, one cert resolve.
//!
//! Every arm runs in busbar-core-connector, beside `HostNeeds` and its harness (`need/tests/host.rs`: the
//! kernel's real `Binder` with frozen CHECK endpoints, a counting resolver and custody, a scripted `NeedIo`).
//! This crate has no `HostNeeds` and cannot build a `NeedOut`, and no production item is widened for a test
//! (SDK-SAFE-TEST-HOST), so the arms moved there (WBS rule 10: the owner's crate):
//!
//! - `reusable_opens_resolve_and_judge_once`: `busbar_core_connector::need::need_host::reusable_opens_resolve_and_judge_once` (and a certificate
//!   rotation or a guard publication re-dials once).
