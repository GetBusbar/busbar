// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel-verb store face and the idempotency replay window.

use busbar_contract::caps::{AdminVerb, Grant};

/// Replay window (seconds) — 600 s, exactly `IDEMPOTENCY_TTL_SECS` in 1.5.5/1.6.0-legacy admin.
pub const IDEMPOTENCY_TTL_SECS: u64 = 600;

/// A store-layer error. The admin verb-execution unit maps it the same fail-closed way it maps a
/// governance failure.
#[derive(Debug)]
pub enum StoreError {
    /// The named resource does not exist.
    NotFound,
    /// The underlying store failed; details are for the integrator's own logs only.
    Failed,
}

/// The store seam.
pub type StoreCall<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), StoreError>> + Send + 'a>>;

/// Privileged asynchronous recovery operations. Success requires native
/// durable confirmation, including when the original waiter was cancelled.
pub trait Store {
    /// `// contract:` deliberately break the journal chain (disaster recovery). Off-node CLI also
    fn chain_break<'a>(&'a self, admin: &'a Grant<AdminVerb>) -> StoreCall<'a>;
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod limit_bounds {
    use super::*;

    #[test]
    fn idempotency_ttl_secs_fires_at_its_published_value() {
        assert_eq!(IDEMPOTENCY_TTL_SECS, 600);
        assert_eq!(IDEMPOTENCY_TTL_SECS, 10 * 60);
    }
}
