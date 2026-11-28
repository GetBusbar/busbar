// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! busbar-plugin-sdk: the one plugin ABI crate core and every plugin build on (SDK-CRATE-DESIGN rev 3): the ABI
//! definitions and their one codec, read and written by the same code on both sides of the boundary.
//!
//! Layout (prepared for the generic + kind split, `abi::generic` + `abi::kind::<kind>`): the generic contract
//! (records, host, need, call, stamp, plugin, fp) and the seven kinds (`kinds::*`) at the root; `ffi`, the C-layout
//! boundary and its entry glue, re-exported from busbar-ffi, the one crate of the tree that holds `unsafe`; `secure` (always);
//! features `host` (core's side of the calling glue, with core's HostFns bodies injected), `json`, `count`,
//! `http1`, `date`, `codec`, `memio`. The loader's side (dlopen, symbol resolve, image bounds) is core's, never here.
//!
//! The MIN-3 plugin interface (ABI-MIN3-INTERFACE, round 34): the records codec, Host services, Need steps,
//! the plugin header, `Open`/`Describe`, the stamp, the fingerprint and the seven kind traits; feature `host`
//! adds core's side (§10). Feature `memio` adds the in-memory IO adapter (§9) transports use: the hyper helper
//! of the labelled output shape (WIRE-022), off by default. Feature `json` adds the strict document check.
//!
//! Wave 0 (W0-ABI) landed every frozen signature as a compiling stub; each wave-1 task replaces the stubs in
//! the files it owns. W1-A1 owns this file, `types.rs`, `records.rs`, `fail.rs`, `fp.rs`, `versions.rs` and the
//! `mechanism!` block. The crate has no `unsafe` (owner ruling, `forbid(unsafe_code)`): every IF item that needs it
//! lives in busbar-ffi (`ffi`), the one unsafe crate (SDK-CRATE-DESIGN §10), and is re-exported here under its frozen path: the
//! views, `Status`/`KindCode`/`Token`, the `Host` table, the `Plugin` header, `ChainBytes`, the slot table and
//! `Out`'s in-place writes (wrapped by `records::Out`). The safe host methods are `host::HostExt`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

/// The `mechanism!` block (IF §7.5). It emits its items unchanged and records their tokens, doc comments
/// included, as `stringify!` spells them; `fp::CORE_FP` folds the three blocks here (records.rs, host.rs,
/// need.rs, in that order) and then busbar-ffi's three (`crate::ffi::MECHANISM`) with `fp`'s whitespace-blind FNV-1a, so a token or doc change in any
/// block moves CORE_FP and the pin in `ci/abi.pin` fails until it is moved with it. The rustc pin there covers
/// token-spelling drift (r4 §3.2). Each block holds only the `#[repr(C)]`/Pod type definitions and `pub const`
/// items §7.5 lists; impl blocks, the safe API, slots and the bridge stay outside, so refactoring them never
/// moves CORE_FP.
///
/// W1-A1: the IF writes the matcher as `$(#[doc = $d:literal])* $item:item` with the doc values hashed through
/// `concat!`. In `macro_rules` that matcher is a local ambiguity (a `#` can open either the doc repetition or
/// the `item` fragment), so the block is taken as token trees and its docs are hashed where they stand.
macro_rules! mechanism {
    ($($item:tt)*) => {
        $($item)*
        /// This block's tokens, doc comments included (IF §7.5); `fp::CORE_FP` folds it.
        pub(crate) const MECHANISM_BLOCK: &str = stringify!($($item)*);
    };
}

/// The audit vocabulary (moved from busbar-contract `vocab`): the `outcome`/`reason` tokens a chained record carries.
pub mod audit_vocab;
/// The billable-item shapes a plane fills (moved from busbar-contract `billing`).
#[cfg(feature = "count")]
pub mod billing;
/// The one owning byte handle on the plugin surface (`SlabBytes`, moved from busbar-contract `bounded`).
pub mod bounded;
#[doc(hidden)]
pub mod bridge;
pub mod call;
#[cfg(feature = "codec")]
pub mod codec;
pub mod codes;
/// The upstream-credential mode a section and its registrations spell (moved from busbar-contract `config`).
#[cfg(feature = "config")]
pub mod config;
#[cfg(feature = "count")]
pub mod count;
#[cfg(feature = "date")]
pub mod date;
/// The diagnostic shapes: catalog entry, `BUSBAR-NNNN` banner, coded operator message (moved from busbar-contract).
pub mod diagnostic;
/// The neutral `<n><unit>` duration grammar (moved from busbar-contract).
pub mod duration;
pub mod fail;
/// The plugin boundary's C-layout values and entry glue: busbar-ffi, the one crate that holds `unsafe`.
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
/// The JSON-RPC 2.0 envelope reader and writers (moved from busbar-contract).
#[cfg(feature = "json")]
pub mod jsonrpc;
pub mod kind;
pub mod kinds;
pub mod ladder;
/// The media carriers: lenient base64 into a slab (moved from busbar-contract).
#[cfg(feature = "codec")]
pub mod media;
#[cfg(feature = "memio")]
pub mod memio;
pub mod need;
/// The URL reader and the destination host checks (moved from busbar-contract).
#[cfg(feature = "net")]
pub mod net;
/// The plane words core and a plane both spell (moved from busbar-contract `plane`, `member_set`).
pub mod plane_words;
pub mod plugin;
/// The event-stream framing and the upstream error vocabulary (moved from busbar-contract).
#[cfg(feature = "protocol")]
pub mod protocol;
pub mod records;
pub mod resource_admission;
/// The section split a plane reads its settings with, and its reserved words (moved from busbar-contract).
#[cfg(feature = "config")]
pub mod section;
/// Wiping byte storage shared with the core contract.
pub mod secure;
pub mod slots;
/// The closed JSON span grammar (moved from busbar-contract).
#[cfg(feature = "json")]
pub mod spans;
pub mod stamp;
pub mod types;
pub mod unit_sum;
/// What an upstream's answer means: the status classes and their dispositions (moved from busbar-contract).
pub mod upstream;
pub mod versions;
pub mod vocab;
pub mod wire;
/// YAML pinned to busbar 1.5.5's meaning and the typed reading behind `section` (moved from busbar-contract).
#[cfg(feature = "config")]
pub mod yaml;

pub use kinds::auth::{Auth, auth};
pub use kinds::export::{Export, export};
pub use kinds::hook::{Hook, hook};
pub use kinds::plane::{Plane, plane};
pub use kinds::secret::{Secret, secret};
pub use kinds::store::{Store, store};
pub use kinds::transport::{Transport, transport};

/// `export!` emits the one exported symbol (IF §7.7). It is busbar-ffi's, the only macro that crate exports,
/// because its `#[unsafe(no_mangle)]` is the one `unsafe` a plugin's cdylib cannot avoid (expanded from busbar-ffi's
/// macro and justified there; the plugin's own source holds no `unsafe` token).
pub use busbar_ffi::export;
