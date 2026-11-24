// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SECRET KIND'S ABI WORDS: its version and the error kinds a refused `resolve` carries.

/// The secret kind's ABI version.
pub const ABI_VERSION: u32 = super::versions::SECRET.raw();

/// The error kinds' old path: their definitions live in [`crate::secret::codes`]. This re-export
/// goes when `abi/` does.
pub use crate::secret::codes::{
    ERROR_KIND_DENIED, ERROR_KIND_INTERNAL, ERROR_KIND_INVALID, ERROR_KIND_NOT_FOUND,
};
