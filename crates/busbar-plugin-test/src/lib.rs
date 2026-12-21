// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Safe plugin test harness and conformance suites (`#![forbid(unsafe_code)]`).
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_contract::canary_scan;
pub mod errors;
pub mod fake_needs;
/// Full JSON Schema validator (`jsonschema`) for test suites; core uses a stricter subset.
pub mod full_schema;
/// Wire golden recorder for plugin answers.
pub mod golden;
/// Cross-protocol translation-matrix table readers (`cells.tsv`, `shapes.tsv`, cases).
pub mod spec;
/// Per-kind conformance suites and migration suite.
pub mod suites;

#[path = "host_target/test_rt.rs"]
pub(crate) mod test_rt;

pub use busbar_contract::abi_scan;
/// Thread-local `(growth, drop)` wipe counts for zeroization assertions.
pub use busbar_contract::secure::wipe_counts;
pub use busbar_plugin_sdk::ffi::test_watch::{Block, Freed, Watch};
pub use busbar_ports::auth::{LoginAnswer, LoginIn};
pub use busbar_ports::plane::{PlaneOut, TargetIn};
pub use busbar_ports::{CallCx, PortError};
pub use fake_needs::{ConnScript, FakeNeeds};

/// Test [`CallCx`] expiring `within` from now (`mono_ns == 0`); saturates to expired on overflow.
#[must_use]
pub fn call_cx(within: std::time::Duration) -> CallCx {
    let now = std::time::Instant::now();
    CallCx {
        deadline: now.checked_add(within).unwrap_or(now),
        request_id: 1,
        stack: busbar_plugin_sdk::host_side::caller::CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

#[cfg(feature = "test-seal")]
pub use busbar_contract::caps::KernelSeal;

#[cfg(all(test, feature = "target-sockets"))]
#[path = "host_target/socket_tests.rs"]
mod socket_tests;

#[cfg(feature = "target-sockets")]
#[path = "host_target/sockets.rs"]
pub mod sockets;

#[cfg(feature = "target-fetch")]
#[path = "host_target/live_fetch.rs"]
pub mod live_fetch;

/// Typed live store test harness; never exports a production `KernelSeal`.
#[cfg(feature = "test-seal")]
pub mod store;

/// Native message transport conformance harness; never a production listener.
#[cfg(feature = "target-native-stream")]
#[path = "host_target/native_stream.rs"]
pub mod native_stream;

#[cfg(test)]
mod call_context_tests {
    #[test]
    fn unrepresentable_deadline_is_expired_instead_of_panicking() {
        let context = super::call_cx(std::time::Duration::MAX);
        assert!(context.deadline <= std::time::Instant::now());
    }
}
