// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side ABI runtime (`feature = "host"`), re-exported under `crate::host::*`.

pub mod answer;
pub mod caller;
pub mod codec;
pub mod digest_streams;
pub mod driver;
pub mod entry;
pub mod host_vt;
pub mod lend;
pub mod needs;
pub mod out_bufs;
pub mod proxy;
pub mod scrub;
pub mod watch;

/// Re-exports of `busbar-ffi` kind markers and `Session` for host crates that do not depend on `busbar-ffi` directly.
pub mod boundary {
    pub use crate::ffi::host::Session;
    pub use crate::ffi::{Kind, kind};
}

pub use answer::*;
pub use caller::*;
pub use driver::*;
pub use host_vt::*;
pub use needs::*;
pub use out_bufs::*;
pub use scrub::*;
pub use watch::*;
