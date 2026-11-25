// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Read-only artifact metadata. No module opens or executes an image.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
pub mod civil;
pub mod extensions;
pub mod measurement;
pub mod observe;
pub mod plugin;
/// The version this engine reports (stamped from the release tag) and its engine-range comparison.
pub mod release;
pub mod rendering;
pub mod rows;
/// SemVer 2.0 precedence for plugin version floors (#359 SEC-L11, DES-359 r3 L11).
pub mod semver;
pub mod settings_schema;
pub mod versions;
/// A public JSON blob's wire format.
pub const BLOB_JSON: u32 = 1;
/// An absent blob's wire format (the mechanism ABI's `BLOB_ABSENT`).
pub const BLOB_ABSENT: u32 = 0;
