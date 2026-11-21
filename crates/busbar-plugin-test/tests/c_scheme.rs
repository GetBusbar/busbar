// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-SCHEME (ABI-MIN3-INTERFACE §14): Plaintext `http://` FETCH by stated class (lib.rs:211-213).
//!
//! Every arm runs in busbar-core-connector, beside `HostNeeds` and its harness (`need/tests/host.rs`: the
//! kernel's real `Binder` with frozen CHECK endpoints, a counting resolver and custody, a scripted `NeedIo`).
//! This crate has no `HostNeeds` and cannot build a `NeedOut`, and no production item is widened for a test
//! (SDK-SAFE-TEST-HOST), so the arms moved there (WBS rule 10: the owner's crate):
//!
//! - `plaintext_fetch_by_class`: `busbar_core_connector::need::need_host::plaintext_fetch_by_class` (refused in the open-web class even under
//!   `accept: plaintext`, admitted in the others under it).
