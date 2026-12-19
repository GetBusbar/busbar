// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3: the six locked steps (Authenticate, Verify, Approve, Admit, Route, Audit), money, audit and stored formats (budget 14,000). RC3-DESIGN §1.1 lists its modules; each arrives with the milestone that proves it (§4.1).

#![forbid(unsafe_code)]

/// Emits each method as written, one line each (plain accessors and builders kept on one line); busbar-admin uses it too.
#[macro_export]
macro_rules! impl_one {
    ($($(#[$m:meta])* $vis:vis fn $f:ident $(<$($g:tt)*>)? ($($args:tt)*) $(-> $r:ty)? $body:block)*) => {
        $($(#[$m])* $vis fn $f $(<$($g)*>)? ($($args)*) $(-> $r)? $body)*
    };
}

pub mod atrest;
pub mod audit;
pub mod authn;
mod byok;
#[cfg(test)]
#[path = "byok_tests.rs"]
mod byok_tests;
mod channel;
pub mod connections;
pub mod directory;
mod envelope;
mod exchange;
pub mod export;
mod frozen_customer_text;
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

/// Acquires a mutex, recovering from poison (rc3 shared helper).
pub(crate) fn lock_of<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
#[cfg(test)]
mod admin_class_tests;
#[cfg(test)]
mod responder_tests;
