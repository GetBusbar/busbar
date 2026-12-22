// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin-visible contract, and nothing else: the traits a plugin implements, the closed
//!
//! THE SEAM SURFACE: every module below states its side. `PLUGIN INTERFACE` modules (with `abi/`)
//! are the seam a plugin builds against. `HOST-SIDE` modules (`auth`, `auth_calls`, `conn`,
//! `host_records`, `observation`, `services`) are core's own: a plugin-facing module never names
//! one, so their types may change without touching the seam. The `HOST-SIDE RE-EXPORTS` module
//! (`rendering`) is core's name for another crate's definitions and holds none of its
//! own. The source rule `seam_surface` holds this.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]

/// Emits its items as written (test-support helpers kept compact, as host and engine do).
#[cfg(any(test, feature = "test-support"))]
macro_rules! impl_one {
    ($($tt:tt)*) => {
        $($tt)*
    };
}

#[allow(missing_docs)]
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod auth;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod digest;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod extensions;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod measurement;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod observation;
/// HOST-SIDE RE-EXPORTS: core's names for another crate's definitions; holds no definition of its own.
pub mod rendering;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod route;
/// The one crypto API (CRYPTO-SEAM): every hash, MAC, key, signature, random draw and TLS config.
pub use busbar_crypto as crypto;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod auth_calls;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod authz;

#[allow(missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod abi;

#[cfg(any(test, feature = "test-support"))]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod abi_scan;

/// The Q24 wipe proof (`WipeProof`): the one home of the scan this crate's own wipe tests and the
/// plugin test facade (`busbar_plugin_test::canary_scan`) both use. Test-only: it rides
/// `test-support`.
#[cfg(any(test, feature = "test-support"))]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod canary_scan;

/// The metrics fixtures shared by core and exporter conformance witnesses. Test-only: it rides
/// `test-support`.
#[cfg(any(test, feature = "test-support"))]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod test_support;

#[cfg(test)]
#[path = "tests/allocation_observer.rs"]
mod alloc_counter;

#[cfg(test)]
#[path = "tests/jsonrpc_alloc_tests.rs"]
mod jsonrpc_alloc_tests;

#[cfg(test)]
#[path = "tests/wipe_support.rs"]
mod support;

#[allow(missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod billing;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod bounded;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod caps;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod civil;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod clock;
#[allow(missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod codec;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod config;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod config_time;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod confined_path;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod conn;
pub use busbar_plugin_sdk::count::quantity as count;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod dest;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod diagnostic;
/// The coded-message constructor macro (`coded_text!`): the sdk's, beside its `diagnostic` shapes.
pub use busbar_plugin_sdk::coded_text;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::duration;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod export_calls;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod export_stream;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod grammar;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod header;

#[allow(missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod hook_wire;
#[allow(missing_docs)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod hooks;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod host_records;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod ids;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod json;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::jsonrpc;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod kept;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod kinds;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::media;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod member_set;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod mono_instant;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::net;
#[allow(missing_docs)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod operation;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod persistence;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plane;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plane_calls;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plugin;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plugin_rows;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::protocol;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod provider_keys;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod redacted;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod response_delivery;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod retry;

#[allow(missing_docs)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod records;
#[allow(missing_docs)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod secret;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod secure;
/// The fixture class names tests meter by. Test-only: it rides `test-support`.
#[cfg(any(test, feature = "test-support"))]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod test_units;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod secret_ref;
/// Settings sensitivity: every plugin setting is sensitive unless its schema declares it public.
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod settings_public;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plugin_settings;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod secret_fields;
/// HOST-SIDE: the version this engine reports, stamped at build from the release tag (RC1-VERSION-STRINGS); owned
/// by the artifact metadata crate beside the one comparator that orders it.
pub use busbar_artifact_verifier::metadata::release;
/// SemVer 2.0 precedence for plugin version floors (#359 SEC-L11); owned by the artifact metadata
/// crate so the standalone artifact verifier compares floors with the same one comparator.
pub use busbar_artifact_verifier::metadata::semver;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::section;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod services;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod signal;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::spans;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod stage_probe;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod storage;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod surface;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod transport;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod unit;
/// The config stamp and the one upgrade line for a refused pre-1.6.0 config (MIGRATE-ON-BOOT).
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod upgrade;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::audit_vocab as vocab;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::upstream;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod work_count;
/// YAML: serde-saphyr pinned to 1.5.5's meaning, with ciborium's ordered `Value` as the tree.
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub use busbar_plugin_sdk::yaml;

/// THE HEADER VOCABULARY the protocol-seam shapes name (`HeaderMap`, `HeaderName`, `HeaderValue`,
pub use http;

/// Milliseconds on the kernel's monotonic clock.
pub type Millis = u64;

pub use bounded::SlabBytes;
pub use count::{Count, CountError};
pub use ids::UnitKey;
pub use redacted::{sha256_hex, Secret};

/// The default admin-scope CEILING for an identity provider that names none (`read-only`). Relocated
pub const DEFAULT_MAX_ADMIN_SCOPE: &str = "read-only";

/// This crate's own test binary counts its allocations through [`alloc_counter::Counting`], the
#[cfg(test)]
extern crate self as busbar_contract;

#[cfg(test)]
#[global_allocator]
static ALLOC: busbar_ffi::test_alloc::Observing<alloc_counter::Counting> =
    busbar_ffi::test_alloc::Observing::new(alloc_counter::Counting::new());
