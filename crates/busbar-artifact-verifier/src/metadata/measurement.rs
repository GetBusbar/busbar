// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// Maximum immutable declarations and cumulative counts per invocation.
pub const MAX_MEASUREMENT_CLASSES: usize = 64;

/// A measurement class or family name: exactly a ledger thing (SDK rc.2, owner pre-freeze ruling). ONE validator
/// for the signed metadata and the LEDGER rows a plugin states, the sdk's `ledger::valid_thing`:
/// `[a-z0-9_.:]{1,64}`, `.` the qualifier separator (`output.priority`, `cache_write.30m`).
pub fn valid_name(bytes: &[u8]) -> bool {
    core::str::from_utf8(bytes).is_ok_and(busbar_plugin_sdk::records::ledger::valid_thing)
}
