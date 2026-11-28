// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! busbar-ffi: the ONE crate of the tree that may hold `unsafe` (owner ruling, SDK-CRATE-DESIGN §10: "1 crate
//! with all unsafe code, every unsafe needs 100% justification"). Every other crate, busbar-plugin-sdk included,
//! is `#![forbid(unsafe_code)]`; the sdk re-exports this crate as `busbar_plugin_sdk::ffi`.
//!
//! **The rule.** Code comes here only when no safe API (std, zerocopy, libloading's safe surface, a safe crate)
//! can do it. Every `unsafe` block or impl carries a `// SAFETY:` comment proving why safe code cannot do it and
//! why it is sound, and a test that exercises it (the audit table names both). The count is pinned per file in
//! the repository's `unsafe.yaml` and only falls; the dependencies are pinned too.
//!
//! **Layout.**
//! - The plugin boundary (always): `raw` (the C-layout values both sides share), `header` (the plugin header,
//!   `LinkedPlugin`, `plugin()` and the one exported macro, `export!`), `vt` (the one call record, entry type
//!   and table type; this crate knows no kind), `shim` (the plugin-side kind entries and the safe `Image`
//!   trait), `slots` (the token table, the instance and the chain box).
//! - Feature `host`: core's calling side (`host`: instances, sessions, chains, the out lease, the crypto arena;
//!   `image`: the admitted image).
//! - Feature `loader`: core's door to an image (`loader`: dlopen, symbol resolve and the bounds check).
//! - Feature `os`: core's operating-system calls that no safe crate covers (reserved; see the module).
//! - Feature `test-support`: test code only (`test_watch`, the allocation watch plugin tests install as their global
//!   allocator; `test_alloc`, the observing allocator core crates' test binaries install).
//!
//! `unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block`
//! are denied here and never allowed below. No `build.rs`, no `include!`, no proc macro of this crate's own.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::multiple_unsafe_ops_per_block)]

/// The `mechanism!` block (IF §7.5), as busbar-plugin-sdk has it: the items unchanged, plus their tokens as
/// `stringify!` spells them, which `CORE_FP` folds after the sdk's own blocks (UNSAFE-MIN §4.5).
macro_rules! mechanism {
    ($($item:tt)*) => {
        $($item)*
        /// This block's tokens, doc comments included; `MECHANISM` lists it for CORE_FP.
        pub(crate) const MECHANISM_BLOCK: &str = stringify!($($item)*);
    };
}

pub mod header;
#[cfg(feature = "host")]
pub mod host;
#[cfg(feature = "host")]
pub mod image;
/// Core's door to an image: dlopen, symbol resolve and the image bounds check (feature `loader`).
#[cfg(feature = "loader")]
pub mod loader;
/// Core's operating-system calls that no safe crate covers (feature `os`).
#[cfg(feature = "os")]
pub mod os;
pub mod raw;
pub mod shim;
pub mod slots;
/// The observing global allocator core crates' test binaries install (feature `test-support`, test code only).
#[cfg(feature = "test-support")]
pub mod test_alloc;
/// The allocation watch a plugin's tests install as their `#[global_allocator]` (feature `test-support`,
/// test code only; reached through busbar-plugin-test).
#[cfg(feature = "test-support")]
pub mod test_watch;
pub mod vt;

pub use header::{LinkedPlugin, Plugin, StampBytes, plugin};
pub use raw::{
    Bytes, ChainBytes, CryptoReq, CryptoRet, Ctx, DeploymentId, EntryScope, HeldBytes, Host,
    HostFns, KindCode, Out, Pair, RawLent, RawOut, Slice, Status, Str, TOKEN_SESSION, Token, View,
};
pub use slots::{ChainBox, ChainRef, Inst, OwnedSlot, Slots, pack, unpack};
pub use vt::{Args, Call, CancelFn, ChainArgs, CloseFn, Entry, Kind, Slot, Table, kind};

/// `ffi`'s `mechanism!` blocks in their fixed order (raw types, header, the call record and the
/// entry aliases). `fp::CORE_FP` folds the root's blocks first, then these, so a layout
/// change here moves CORE_FP (UNSAFE-MIN §4.5; W1-A1F re-pins `ci/abi.pin`).
pub const MECHANISM: [&str; 3] = [
    raw::MECHANISM_BLOCK,
    header::MECHANISM_BLOCK,
    vt::MECHANISM_BLOCK,
];
