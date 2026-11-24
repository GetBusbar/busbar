// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The legacy call vocabulary core still reads: [`Outcome`], the
//! byte range [`Span`] and the payload [`Blob`].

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

/// [`Blob::fmt`]: absent.
pub const BLOB_ABSENT: u32 = 0;
/// [`Blob::fmt`]: one JSON document.
pub use busbar_artifact_metadata::BLOB_JSON;
/// [`Blob::fmt`]: opaque octets.
pub const BLOB_OCTETS: u32 = 3;
/// [`Blob::flags`]: the bytes are secret material; the owner zeroises them on release.
pub const BLOB_SECRET: u32 = 1;

/// A payload: pointer + length, with its format. JSON crosses ONLY as one of these (JSON is only a payload).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Blob {
    /// The bytes; NULL = absent.
    pub ptr: *const u8,
    /// Their length.
    pub len: usize,
    /// [`BLOB_ABSENT`] | [`BLOB_JSON`] | [`BLOB_OCTETS`].
    pub fmt: u32,
    /// [`BLOB_SECRET`].
    pub flags: u32,
}

impl Blob {
    /// No payload.
    pub const ABSENT: Blob = Blob {
        ptr: std::ptr::null(),
        len: 0,
        fmt: BLOB_ABSENT,
        flags: 0,
    };
}

/// HOW A `Blob` IS MADE AND READ, through methods rather than its pointer and
impl Blob {
    /// `bytes`, which live for the program, as opaque octets ([`BLOB_OCTETS`]); state another
    /// format with [`Blob::with_fmt`].
    ///
    /// ```
    /// use busbar_contract::abi::mechanism::call::{Blob, BLOB_JSON};
    /// const SCHEMA: Blob = Blob::of(br#"{"type":"object"}"#).with_fmt(BLOB_JSON);
    /// assert_eq!(SCHEMA.fmt, BLOB_JSON);
    /// ```
    #[must_use]
    pub const fn of(bytes: &'static [u8]) -> Blob {
        Blob {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
            fmt: BLOB_OCTETS,
            flags: 0,
        }
    }

    /// `bytes`, which live for the program, as one JSON document ([`BLOB_JSON`]).
    #[must_use]
    pub const fn json(bytes: &'static [u8]) -> Blob {
        Self::of(bytes).with_fmt(BLOB_JSON)
    }

    /// The same bytes, tagged with [`BLOB_ABSENT`], [`BLOB_JSON`] or [`BLOB_OCTETS`].
    #[must_use]
    pub const fn with_fmt(mut self, fmt: u32) -> Blob {
        self.fmt = fmt;
        self
    }

    /// The payload `len` bytes at `ptr` name (NULL = absent), of `fmt`, flagged `flags`,
    /// unchecked: the host's and the loader's door for the memory they lend one call.
    ///
    /// # Safety
    ///
    /// Every read of the payload finds `len` readable bytes at a
    /// non-NULL `ptr`, alive and unwritten for as long as that read.
    #[must_use]
    pub const unsafe fn from_raw_parts(ptr: *const u8, len: usize, fmt: u32, flags: u32) -> Blob {
        Blob {
            ptr,
            len,
            fmt,
            flags,
        }
    }

    /// The pointer (NULL = absent). Reading it is safe; reading through it is not.
    #[must_use]
    pub const fn ptr(&self) -> *const u8 {
        self.ptr
    }

    /// The length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the payload is empty (absent or zero-length).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes; empty when absent.
    ///
    /// # Safety
    ///
    /// The payload names `len` readable bytes, alive and unwritten for `'a`.
    #[must_use]
    pub unsafe fn bytes<'a>(&self) -> &'a [u8] {
        // SAFETY: the caller's contract.
        unsafe { crate::abi::abi_slice(self.ptr, self.len) }
    }
}
