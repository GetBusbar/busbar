// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The legacy call vocabulary core still reads: [`Outcome`], the byte range [`Span`] and the
//! payload formats [`BLOB_JSON`] and [`BLOB_OCTETS`].

/// The op outcome's old path: its definition lives in [`crate::kinds::codes`]. This re-export
/// goes when `abi/` does.
pub use crate::kinds::codes::Outcome;

/// The byte span's old path: its definition lives in [`crate::records::size_limits`]. This
/// re-export goes when `abi/` does.
pub use crate::records::size_limits::Span;

/// A payload format: one JSON document.
pub use busbar_artifact_metadata::BLOB_JSON;
/// A payload format: opaque octets.
pub const BLOB_OCTETS: u32 = 3;
