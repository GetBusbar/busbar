// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Request pipeline (Authenticate, Verify, Approve, Admit, Route, Audit), billing, audit, and stored formats.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

/// Pass-through macro keeping short accessor and builder items compact across `busbar-engine` and `busbar-admin`.
#[macro_export]
macro_rules! impl_one {
    ($($tt:tt)*) => {
        $($tt)*
    };
}

/// Implements an opaque constant-string `Debug` (prevents recursive `Debug` codegen on large internal state structs).
#[macro_export]
macro_rules! opaque_debug {
    ($($T:ty => $name:literal),* $(,)?) => { $(impl ::std::fmt::Debug for $T { fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result { f.write_str($name) } })* };
}
opaque_debug!(audit::Ledger => "Ledger(..)", authn::Keys => "Keys(..)", trust::TrustBook => "TrustBook(..)");

pub mod atrest;
pub mod audit;
pub mod authn;
pub mod byok;
#[cfg(test)]
#[path = "byok_tests.rs"]
mod byok_tests;
mod channel;
pub mod connections;
pub mod directory;
mod envelope;
mod exchange;
pub mod export;
use busbar_config::frozen_customer_text;
pub mod grants;
pub mod hooks;
pub mod journal;
pub mod lines;
pub mod metrics;
#[cfg(test)]
mod metrics_tests;
pub mod pipeline;
pub mod probe;
pub mod push;
pub mod records;
#[cfg(feature = "dtls")]
pub mod rendezvous;
#[cfg(not(feature = "dtls"))]
pub mod rendezvous {
    pub fn open_datagram(
        _: &[busbar_host::Image],
    ) -> Option<std::sync::Arc<busbar_host::kinds::Transport>> {
        None
    }
    pub fn drain_held() {}
}
pub mod secrets;
pub mod snapshot;
mod standing;
pub mod store;
mod token_exchange;
pub mod tokens;
pub mod transition;
pub mod trust;

pub use authn::{Chain, Keys, Link, Outcome, Principal};
pub use busbar_plugin_sdk::date;
pub use grants::Grants;
pub use pipeline::{Node, Serving};
pub use snapshot::Snapshot;

/// Acquires a mutex, recovering from poison.
pub(crate) fn lock_of<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
#[cfg(test)]
mod admin_class_tests;
#[cfg(test)]
mod config_parity_tests;
#[cfg(test)]
mod failover_tests;
#[cfg(test)]
mod hedge_tests;
#[cfg(test)]
mod hooks_policy_tests;
#[cfg(test)]
mod hooks_tests;
#[cfg(test)]
mod responder_tests;
#[cfg(test)]
mod single_ask_tests;
#[cfg(test)]
mod upstream_error_tests;
#[cfg(test)]
mod zerodefect_tests;
