// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin image admission, typed kind hosts, listeners, TLS, and OS resource drivers over the plugin ABI.

#![forbid(unsafe_code)]

macro_rules! impl_one {
    ($($tt:tt)*) => {
        $($tt)*
    };
}

pub mod carriers;
pub mod crypto;
pub mod egress;
#[cfg(test)]
#[path = "egress_tests.rs"]
mod egress_tests;
pub mod errors;
pub mod image;
mod instance;
pub mod kinds;
pub mod mint;
pub mod needs;
pub mod rt;
pub mod store;
pub mod tls;

pub use image::{admit, Declared, Image, Linked, HOST};

impl_one! { pub fn is_fips_active() -> bool { busbar_artifact_verifier::sign::is_fips_active() } }

impl_one! { pub fn set_deployment(id: [u8; 16]) { busbar_plugin_sdk::host_side::host_vt::set_deployment(id); } }

/// Returns the process-wide deployment id (`dep_` + 32 lowercase hex) once published, or `None`.
pub fn deployment_id() -> Option<String> {
    let raw = busbar_plugin_sdk::host_side::host_vt::vt::deployment();
    (raw.0 != [0u8; 16]).then(|| format!("dep_{}", busbar_plugin_sdk::codec::hex_lower(&raw.0)))
}

pub(crate) fn lock_of<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
