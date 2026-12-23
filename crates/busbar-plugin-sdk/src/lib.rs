// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared plugin ABI definitions, record codec, host services, and kind traits.
//!
//! `forbid(unsafe_code)` is enforced crate-wide; C-layout boundary types and FFI shims are
//! re-exported from `busbar-ffi` (`ffi`). First-party plugins perform all cryptography through
//! `host::HostExt` (feature `core-2-2` opts into core 2.2 host algorithms and stamps core 2.2).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

/// Marks generic core contract POD/const items extracted into `include/busbar/generic.h` for `GENERIC_FP`.
macro_rules! mechanism {
    ($($item:tt)*) => {
        $($item)*
    };
}

/// Internal wire module re-exports for adapter macros (`$crate::__wire`).
#[doc(hidden)]
pub mod __wire {
    pub use crate::{bridge, call, fail, ffi, host, need, plugin, records, types, wire};
}

/// Audit outcome/reason vocabulary tokens.
pub mod audit_vocab;
/// Billable-item types populated by planes.
#[cfg(any(feature = "billing", feature = "count"))]
pub mod billing;
/// Owned bounded byte handle (`SlabBytes`).
pub mod bounded;
#[doc(hidden)]
pub mod bridge;
pub mod call;
#[cfg(feature = "codec")]
pub mod codec;
pub mod codes;
/// Upstream credential configuration modes.
#[cfg(feature = "config")]
pub mod config;
#[cfg(feature = "count")]
pub mod count;
#[cfg(feature = "date")]
pub mod date;
/// Operator diagnostic catalog and coded message formatting.
pub mod diagnostic;
/// `<n><unit>` duration grammar.
pub mod duration;
pub mod fail;
/// C-layout boundary types and FFI entry glue re-exported from `busbar-ffi`.
pub use busbar_ffi as ffi;
pub mod fp;
pub mod generic;
pub mod host;
#[cfg(feature = "host")]
pub mod host_side;
#[cfg(feature = "http1")]
pub mod http1;
#[cfg(feature = "json")]
pub mod json;
/// JSON-RPC 2.0 envelope reader and writers.
#[cfg(feature = "json")]
pub mod jsonrpc;
pub mod kind;
pub mod kinds;
pub mod ladder;
/// Lenient base64 media carriers into bounded slabs.
#[cfg(feature = "codec")]
pub mod media;
#[cfg(feature = "memio")]
pub mod memio;
pub mod need;
/// URL parsing and destination host validation.
#[cfg(feature = "net")]
pub mod net;
/// Shared plane vocabulary constants.
pub mod plane_words;
pub mod plugin;
/// Event-stream framing and upstream error classification.
#[cfg(feature = "protocol")]
pub mod protocol;
pub mod records;
pub mod resource_admission;
/// Plane configuration section splitting and reserved keys.
#[cfg(feature = "config")]
pub mod section;
/// Wiping byte storage shared with the core contract.
pub mod secure;
/// Flat core 2.3 `AnswerSlab` wire layout, builder, and single-pass validator.
pub mod slab;
pub mod slots;
/// Closed JSON span grammar.
#[cfg(feature = "json")]
pub mod spans;
pub mod stamp;
pub mod typed;
pub mod types;
pub mod unit_sum;
/// Upstream status classes and retry/reroute dispositions.
pub mod upstream;
pub mod versions;
pub mod vocab;
pub mod wire;
/// Strict YAML reader backing configuration sections.
#[cfg(feature = "config")]
pub mod yaml;

pub use kinds::auth::{Auth, auth};
pub use kinds::export::{Export, export};
pub use kinds::hook::{Hook, hook};
pub use kinds::plane::{Plane, plane};
pub use kinds::secret::{Secret, secret};
pub use kinds::store::{Store, store};
pub use kinds::transport::{Transport, transport};

/// Emits the plugin cdylib's exported entry symbol (re-exported from `busbar-ffi`).
pub use busbar_ffi::export;
