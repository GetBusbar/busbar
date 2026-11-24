// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The legacy call vocabulary core still reads: [`Outcome`], the byte range [`Span`] and the
//! payload formats [`BLOB_JSON`] and [`BLOB_OCTETS`].

/// What an op answered.
///
/// `Fault` is `0`, so an `out` nobody wrote — zeroed or left as the host's template — reads as a
/// fault, never as a safe default.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The plugin broke its contract (a caught panic, a malformed `out`). Never a safe default.
    Fault = 0,
    /// Done; `out` holds the answer.
    Ready = 1,
    /// Not ready: the plugin registered interest and will `wake` the ticket; the host re-invokes
    /// the same op with `FLAG_RESUME`.
    Pending = 2,
    /// The operation failed, as the kind defines failure. Distinct from any "no opinion" answer.
    Failed = 3,
    /// The plugin refused the operation (a gate, an undeclared need).
    Refused = 4,
}

/// A byte range of a buffer the call names, in bytes; `offset ==`
/// [`SPAN_ABSENT`](super::check::SPAN_ABSENT) = absent (distinct from present and empty). THE one
/// span of every kind.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Byte offset into the buffer; [`SPAN_ABSENT`](super::check::SPAN_ABSENT) = absent.
    pub offset: u32,
    /// Byte length.
    pub len: u32,
}

impl Span {
    /// THE EMPTY DECLARATION: every field zero (NULL lists, empty strings, no flags). A plugin
    pub const ZERO: Self = Self { offset: 0, len: 0 };
}

/// A payload format: one JSON document.
pub use busbar_artifact_metadata::BLOB_JSON;
/// A payload format: opaque octets.
pub const BLOB_OCTETS: u32 = 3;
