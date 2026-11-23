// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-POOL-STATE (ABI-MIN3-INTERFACE §14): Pooled-conn ids (round 19). FakeNeeds mints the same way (`fake_needs`
//! unit tests). The store and directory arms run in their repos.
//!
//! Every arm runs in busbar-core-connector, beside `HostNeeds` and its harness (`need/tests/host.rs`: the
//! kernel's real `Binder` with frozen CHECK endpoints, a counting resolver and custody, a scripted `NeedIo`).
//! This crate has no `HostNeeds` and cannot build a `NeedOut`, and no production item is widened for a test
//! (SDK-SAFE-TEST-HOST), so the arms moved there (WBS rule 10: the owner's crate):
//!
//! - `pooled_ids_through_the_connector`: `busbar_core_connector::need::need_host::pooled_ids_through_the_connector` (minted per instance per dial,
//!   the same id on reuse and through STARTTLS, never repeated; a `Guard::publish` flushes the pool).
