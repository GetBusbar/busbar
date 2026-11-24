// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SECRET KIND'S ABI WORDS: its version and the error kinds a refused `resolve` carries.

/// The secret kind's ABI version.
pub const ABI_VERSION: u32 = super::versions::SECRET.raw();

/// A FAILED `resolve`'s error kind: the named secret does not exist.
pub const ERROR_KIND_NOT_FOUND: u32 = 1;
/// A FAILED `resolve`'s error kind: the caller is not entitled to it.
pub const ERROR_KIND_DENIED: u32 = 3;
/// A FAILED `resolve`'s error kind: the settings blob is malformed or the value has an invalid representation.
pub const ERROR_KIND_INVALID: u32 = 4;
/// A FAILED `resolve`'s error kind: an internal fault in the plugin, not classified above.
pub const ERROR_KIND_INTERNAL: u32 = 5;
