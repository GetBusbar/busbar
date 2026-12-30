// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin image admission, typed kind hosts, listeners, TLS, and OS resource drivers over the plugin ABI.
//!
//! Host dev-build packages (`busbar-dev-build/<sha>`) carry the prebuilt `busbar-plugin-conformance`
//! binaries verified against `busbar-release-tools` (`60ba1b1f`, core `bind_error` parity) alongside
//! the engine binaries.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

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
#[cfg(test)]
#[path = "script_tests.rs"]
pub(crate) mod script_tests;
pub mod store;
pub mod tls;

pub use image::{admit, Declared, Image, Linked, HOST};
pub use instance::off_runtime;

/// The target's `O_NOFOLLOW`, for `custom_flags`. Linux numbers it per architecture, and another one's value can be
/// `O_DIRECT`: take it from rustix, never from a literal.
#[cfg(unix)]
pub const O_NOFOLLOW: i32 = rustix::fs::OFlags::NOFOLLOW.bits() as i32;

impl_one! { pub fn is_fips_active() -> bool { busbar_artifact_verifier::sign::is_fips_active() } }

impl_one! { pub fn set_deployment(id: [u8; 16]) { busbar_plugin_sdk::host_side::host_vt::set_deployment(id); } }

/// Returns the process-wide deployment id (`dep_` + 32 lowercase hex) once published, or `None`.
pub fn deployment_id() -> Option<String> {
    let raw = busbar_plugin_sdk::host_side::host_vt::vt::deployment();
    (raw.0 != [0u8; 16]).then(|| format!("dep_{}", busbar_plugin_sdk::codec::hex_lower(&raw.0)))
}

/// `eprintln!` held to the console level in force: `say!(2, "...")` is a WARN line ([`console`]).
#[macro_export]
macro_rules! say {
    ($level:expr, $($line:tt)+) => { $crate::console($level, format_args!($($line)+)) };
}

/// The console level in force: 0 off, 1 error, 2 warn, 3 info, 4 debug, 5 trace.
static CONSOLE_LEVEL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(3);

impl_one! {
    pub fn set_console_level(level: u8) { CONSOLE_LEVEL.store(level, std::sync::atomic::Ordering::Relaxed); }
    /// Whether the console level in force shows a line of `level`; level 0 is always shown.
    pub fn console_shows(level: u8) -> bool { level <= CONSOLE_LEVEL.load(std::sync::atomic::Ordering::Relaxed) }
    /// One line of `level` on stderr, when shown. A closed stderr is ignored, where `eprintln!` would panic.
    pub fn console(level: u8, line: std::fmt::Arguments<'_>) { if console_shows(level) { let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{line}\n")); } }
}

pub(crate) fn lock_of<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
