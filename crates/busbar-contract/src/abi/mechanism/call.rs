// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The legacy call vocabulary core still reads: [`Outcome`], the borrowed string [`AbiStr`], the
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

/// Borrowed UTF-8 bytes: pointer + length. NULL = absent.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AbiStr {
    /// The bytes; NULL = absent.
    pub ptr: *const u8,
    /// Their length.
    pub len: usize,
}

impl AbiStr {
    /// `bytes`, borrowed for the call they cross in.
    #[must_use]
    pub fn over(bytes: &[u8]) -> AbiStr {
        AbiStr {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
        }
    }
}

/// Construct and read an `AbiStr` through its methods rather than its pointer and length fields:
///
/// * [`AbiStr::of`] / [`AbiStr::of_bytes`] — memory that lives for the program (a Statement's
///   strings, a row's, a `'static` answer);
/// * [`AbiStr::over`] borrows bytes for one call. Keep the backing slice alive and unchanged
///   until the call returns.
/// * [`AbiStr::ABSENT`] — no string (NULL).
///
/// The host and the loader, which lend memory for one call, make one with the `unsafe`
/// [`AbiStr::from_raw_parts`]. A read of the bytes is `unsafe` ([`AbiStr::bytes`]): a value
/// copied out of a call's `in` names memory the host lent for that call alone. A plugin reads the
/// strings the host lends it through its lent input.
///
/// ```
/// use busbar_contract::abi::mechanism::call::AbiStr;
/// const NAME: AbiStr = AbiStr::of("echo");
/// assert_eq!((NAME.ptr(), NAME.len()), (NAME.ptr, NAME.len));
/// ```
impl AbiStr {
    /// No string: a NULL pointer, zero length.
    pub const ABSENT: AbiStr = AbiStr {
        ptr: std::ptr::null(),
        len: 0,
    };

    /// `s`, which lives for the program. An empty `s` is present and empty, never absent.
    ///
    /// ```
    /// use busbar_contract::abi::mechanism::call::AbiStr;
    /// const NAME: AbiStr = AbiStr::of("echo");
    /// assert_eq!(NAME.len(), 4);
    /// assert!(!AbiStr::of("").is_absent());
    /// ```
    #[must_use]
    pub const fn of(s: &'static str) -> AbiStr {
        Self::of_bytes(s.as_bytes())
    }

    /// `bytes` (any bytes: a field value, a header), which live for the program.
    #[must_use]
    pub const fn of_bytes(bytes: &'static [u8]) -> AbiStr {
        AbiStr {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    /// The string `len` bytes at `ptr` name (NULL = absent), unchecked: the host's and the
    /// loader's door for the memory they lend one call.
    ///
    /// # Safety
    ///
    /// Every read of the string (the host's, or the plugin's through [`AbiStr::bytes`]) finds
    /// `len` readable bytes at a non-NULL `ptr`, alive and unwritten for as long as that read: the
    /// host keeps what it lends a call alive until the call returns, and nothing it lends reaches
    /// data read after it.
    #[must_use]
    pub const unsafe fn from_raw_parts(ptr: *const u8, len: usize) -> AbiStr {
        AbiStr { ptr, len }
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

    /// Whether the string is empty (absent or zero-length).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the string is absent (NULL).
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        self.ptr.is_null()
    }

    /// The bytes; empty when absent.
    ///
    /// # Safety
    ///
    /// The string names `len` readable bytes, alive and unwritten for `'a`: one made by
    /// [`AbiStr::of`] always does; one lent by a plugin until its next refresh generation;
    /// one the host lent a call, until the call returns.
    #[must_use]
    pub unsafe fn bytes<'a>(&self) -> &'a [u8] {
        // SAFETY: the caller's contract.
        unsafe { crate::abi::abi_slice(self.ptr, self.len) }
    }

    /// The bytes as UTF-8; `""` when absent.
    ///
    /// # Safety
    ///
    /// As [`AbiStr::bytes`].
    ///
    /// # Errors
    ///
    /// The bytes are not UTF-8.
    pub unsafe fn as_str<'a>(&self) -> Result<&'a str, std::str::Utf8Error> {
        // SAFETY: the caller's contract.
        std::str::from_utf8(unsafe { self.bytes() })
    }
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
    /// As [`AbiStr::from_raw_parts`]: every read of the payload finds `len` readable bytes at a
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
    /// As [`AbiStr::bytes`]: the payload names `len` readable bytes, alive and unwritten for `'a`.
    #[must_use]
    pub unsafe fn bytes<'a>(&self) -> &'a [u8] {
        // SAFETY: the caller's contract.
        unsafe { crate::abi::abi_slice(self.ptr, self.len) }
    }
}
