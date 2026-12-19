// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc3: every plugin image and OS resource, over the frozen plugin ABI (RC3-DESIGN §1.1, budget 7,500). The ABI
//! and its host side are `busbar-plugin-sdk`'s, reused byte-identical; this crate adds only what is core's.

#![forbid(unsafe_code)]

/// Emits each method as written, one line each (plain accessors and builders kept on one line).
macro_rules! impl_one {
    ($($(#[$m:meta])* $vis:vis fn $f:ident($($args:tt)*) $(-> $r:ty)? $body:block)*) => {
        $($(#[$m])* $vis fn $f($($args)*) $(-> $r)? $body)*
    };
}

pub mod carriers;
pub mod crypto;
pub mod egress;
#[cfg(test)]
#[path = "egress_tests.rs"]
mod egress_tests;
pub mod image;
mod instance;
pub mod kinds;
pub mod mint;
pub mod needs;
pub mod rt;
pub mod store;
pub mod tls;

pub use image::{admit, Declared, Image, Linked, HOST};

// Whether the compiled cryptographic backend requires FIPS plugin admission by default.
impl_one! { pub fn is_fips_active() -> bool { busbar_artifact_verifier::sign::is_fips_active() } }

/// Publishes the process-wide 16-byte deployment identity into the plugin host vtable once at boot.
impl_one! { pub fn set_deployment(id: [u8; 16]) { busbar_plugin_sdk::host_side::host_vt::set_deployment(id); } }

/// Returns the process-wide deployment id (`dep_` + 32 lowercase hex) once published at boot, or `None` if unset.
pub fn deployment_id() -> Option<String> {
    let raw = busbar_plugin_sdk::host_side::host_vt::vt::deployment();
    (raw.0 != [0u8; 16]).then(|| format!("dep_{}", busbar_plugin_sdk::codec::hex_lower(&raw.0)))
}

pub(crate) fn lock_of<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
