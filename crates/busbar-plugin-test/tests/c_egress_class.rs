// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-EGRESS-CLASS (ABI-MIN3-INTERFACE §14): Stated egress classes are judged; two classes on one instance get two
//! PoolKeys; a class above 4 is INVALID (the decode half is C-NEED-DECODE's, run here).
//!
//! Every arm runs in busbar-core-connector, beside `HostNeeds` and its harness (`need/tests/host.rs`: the
//! kernel's real `Binder` with frozen CHECK endpoints, a counting resolver and custody, a scripted `NeedIo`).
//! This crate has no `HostNeeds` and cannot build a `NeedOut`, and no production item is widened for a test
//! (SDK-SAFE-TEST-HOST), so the arms moved there (WBS rule 10: the owner's crate):
//!
//! - `stated_classes_are_judged`: `busbar_core_connector::need::need_host::stated_classes_are_judged`.
