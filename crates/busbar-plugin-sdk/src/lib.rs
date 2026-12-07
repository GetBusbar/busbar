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
//! **Cryptography (owner rule, 5 Dec 2026).** Every first-party plugin does ALL of its cryptography through the
//! Engine's host crypto: `host::HostExt` and `host::alg`, including core 2.2's `alg::PBKDF2_HMAC_SHA512`,
//! `alg::AES_CBC_ENCRYPT` and `alg::AES_CBC_DECRYPT` (`HostExt::pbkdf2_sha512_into`, `aes_cbc_encrypt_into`,
//! `aes_cbc_decrypt_into`, feature `core-2-2`). No crypto crate (RustCrypto `aes`, `cbc`, `des`, `md-5`, `sha1`, `sha2`,
//! `hmac`, `pbkdf2` and the like, `ring`, `openssl`, `rustls`, `aws-lc-*`) is in a plugin's shipped graph; a crypto
//! crate may only be a `[dev-dependencies]` entry for a host test double. A protocol that needs an algorithm the host
//! lacks gets an additive host extension, never a crate. A FIPS Engine refuses non-approved algorithms (MD5, DES, MD4;
//! status UNAVAILABLE, `CryptoErr::Unavailable`): the plugin then refuses that protocol mode with a clear error of
//! its own and never falls back. Enforced by busbar-ci `templates/plugin.yml` `.crypto-graph` (contract: busbar-ci
//! `docs/PLUGIN-PINNING.md` section 10); exceptions only by owner decision. Feature `core-2-2` is also what makes
//! `plugin!` stamp core 2.2 (stamping follows use): without it an image stamps core 2.1 and loads on a 2.1 Engine.
//!
//! Wave 0 (W0-ABI) landed every frozen signature as a compiling stub; each wave-1 task replaces the stubs in
//! the files it owns. W1-A1 owns this file, `types.rs`, `records.rs`, `fail.rs`, `fp.rs`, `versions.rs` and the
//! `mechanism!` block. The crate has no `unsafe` (owner ruling, `forbid(unsafe_code)`): every IF item that needs it
//! lives in busbar-ffi (`ffi`), the one unsafe crate (SDK-CRATE-DESIGN §10), and is re-exported here under its frozen path: the
//! views, `Status`/`KindCode`/`Token`, the `Host` table, the `Plugin` header, `ChainBytes`, the slot table and
//! `Out`'s in-place writes (wrapped by `records::Out`). The safe host methods are `host::HostExt`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

/// The `mechanism!` block (IF §7.5): it emits its items unchanged and marks them as generic contract. Each
/// block holds only the `#[repr(C)]`/Pod type definitions and `pub const` items §7.5 lists; impl blocks, the
/// safe API, slots and the bridge stay outside. The abi-canon renderer writes every block (these three, records.rs,
/// host.rs and need.rs, and busbar-ffi's) into `include/busbar/generic.h`, whose FNV is `fp::GENERIC_FP`
/// (SDK-CRATE-DESIGN §4): a contract change moves the section, the fingerprint and the pin in `crates/busbar-plugin-sdk/abi.pin`,
/// a doc comment, a refactor or a Rust-only rename moves none of them.
macro_rules! mechanism {
    ($($item:tt)*) => {
        $($item)*
    };
}

/// The wire modules, re-homed for the adapter macros (`$crate::__wire`). A plugin never names this path, and the
/// lint fails one that names the old ones; they turn private after the last plugin is on `typed`.
#[doc(hidden)]
pub mod __wire {
    pub use crate::{bridge, call, fail, ffi, host, need, plugin, records, types, wire};
}

/// The audit vocabulary (moved from busbar-contract `vocab`): the `outcome`/`reason` tokens a chained record carries.
pub mod audit_vocab;
/// The billable-item shapes a plane fills (moved from busbar-contract `billing`). Feature `billing`; still under `count`
/// until every billing plane names `billing` (W-ABI-LOCK D4, step 1 of 2).
#[cfg(any(feature = "billing", feature = "count"))]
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
pub mod typed;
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
