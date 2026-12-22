// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

/// Emits its items as written (witness helpers kept compact, as host and engine do).
#[cfg(any(test, feature = "test-support", feature = "crossing-witness"))]
macro_rules! impl_one {
    ($($tt:tt)*) => {
        $($tt)*
    };
}

pub mod boot;

mod cold;

mod off_path;

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod durable;
pub mod fetch;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[cfg(any(unix, windows))]
mod ffi_thread;
pub mod migration_secrets;
pub mod registry;
pub mod release_trust;

#[cfg(test)]
#[path = "tests/artifact_verifier_parity.rs"]
mod artifact_verifier_parity;
#[cfg(feature = "pack")]
pub mod integer_token;
/// Renders a native image's Statement from its stamp and describe output.
pub mod native_statement;
pub mod pack_native;
pub mod settings_schema;
pub mod sign;
mod stage;
pub mod tarball;
/// Authority-bound canonical release verification.
pub mod verification;

/// Harness half of the `abi_crossings` security test.
#[cfg(any(test, feature = "test-support", feature = "crossing-witness"))]
pub mod abi_crossings;
pub mod adapters;
pub mod admit;
pub mod agree;
pub mod answer;
pub mod call;
mod chains;
/// Host callback table wiring core crypto (`busbar-crypto`) into SDK host hooks.
pub mod host_fns;
#[cfg(any(unix, windows))]
pub mod inspect;
pub mod instance;
pub mod refusal;
/// Compiled-in release pins from `pins/`.
pub mod released;
pub mod scan;
mod upstream_paths;
pub mod watchdog;

/// Safe test host for loading and driving plugins without `unsafe`.
#[cfg(any(test, feature = "test-support"))]
pub mod test_host;
/// Test signer and admission helpers for native images.
#[cfg(any(test, feature = "test-support"))]
pub mod test_native;

pub use sign::EgressPolicy;

pub use fetch::{fetch_plugins, FetchOutcome, FetchSpec};
pub use registry::{
    inventory as inventory_tarballs, scan_and_validate, supported_abi,
    try_inventory as try_inventory_tarballs, InventoryEntry, LoadablePlugin, PluginRegistry,
    SkippedPlugin,
};
pub use stage::{install_native_load_guard, sweep_dead_staging, NativeLoadGuard};

pub fn intern_name(name: &str) -> &'static str {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static INTERNED: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let set = INTERNED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = set.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(existing) = guard.get(name) {
        return existing;
    }

    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    guard.insert(leaked);
    leaked
}

#[cfg(test)]
thread_local! {
    /// Per-thread count of library unloads routed through [`stage::dlclose_on_worker`].
    /// Thread-local rather than global so parallel libtest siblings cannot mask an unrouted drop.
    pub(crate) static UNLOADS_ON_WORKER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
pub fn plugin_library_filename(crate_snake: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        format!("{crate_snake}.dll")
    }
    #[cfg(target_os = "macos")]
    {
        format!("lib{crate_snake}.dylib")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        format!("lib{crate_snake}.so")
    }
}

#[cfg(any(test, feature = "test-support"))]
impl_one! {
    fn is_library_file(file: &str) -> bool {
        if cfg!(target_os = "windows") { let b = file.as_bytes(); return b.len() >= 4 && b[b.len() - 4..].eq_ignore_ascii_case(b".dll"); }
        file.ends_with(if cfg!(target_os = "macos") { ".dylib" } else { ".so" })
    }
}

#[cfg(any(test, feature = "test-support"))]
impl_one! {
    pub fn list_plugin_files(dir: &std::path::Path) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else { return out; };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(file) = path.file_name().and_then(|f| f.to_str()) else { continue; };
            if path.is_file() && is_library_file(file) { out.push(file.to_string()); }
        }
        out.sort();
        out
    }
}

#[cfg(test)]
#[path = "tests/lib_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/both_ways.rs"]
mod both_ways;

#[cfg(test)]
#[path = "tests/ordinary_plane_registry.rs"]
mod ordinary_plane_registry;

#[cfg(test)]
#[path = "tests/work_tally_tests.rs"]
mod work_tally_tests;

#[cfg(test)]
#[path = "tests/judge_credential_tests.rs"]
mod judge_credential_tests;

#[cfg(test)]
#[path = "tests/check_grow_tests.rs"]
mod check_grow_tests;

#[cfg(test)]
#[path = "tests/test_host_exit_tests.rs"]
mod test_host_exit_tests;

/// Process-owned plugin loader resources.
pub mod process;

mod reopen;
