// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Isolated FFI boundary crate holding all `unsafe` code in the workspace.
//! Every other crate is `#![forbid(unsafe_code)]`; `busbar-plugin-sdk` re-exports this crate as `ffi`.

#![forbid(unsafe_op_in_unsafe_fn)]
#![forbid(clippy::undocumented_unsafe_blocks)]
#![forbid(clippy::multiple_unsafe_ops_per_block)]
#![forbid(clippy::missing_safety_doc)]

/// Marks generic ABI items rendered into `include/busbar/generic.h` by `abi-canon`.
macro_rules! mechanism {
    ($($item:tt)*) => {
        $($item)*
    };
}

pub mod header;
#[cfg(feature = "host")]
pub mod host;
#[cfg(feature = "host")]
pub mod image;
#[cfg(feature = "loader")]
pub mod loader;
#[cfg(feature = "os")]
pub mod os;
pub mod raw;
pub mod shim;
pub mod slots;
#[cfg(feature = "test-support")]
pub mod test_alloc;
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
