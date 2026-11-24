// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SHARED SHAPES: the borrowed string and field, the connection facts and the closed

/// A borrowed UTF-8 range — the `(ptr, len)` pair a declared vocabulary field spells out
/// inline, as one `#[repr(C)]` value so a list of them can be borrowed too. A NULL `ptr` is the
/// ABSENT value (an optional fact the plane does not state); a non-null `ptr` is a stated string,
/// even when `len` is 0. Like every decl range it MUST point at bytes that outlive the decl.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DeclStr {
    /// Borrowed UTF-8 bytes (NOT owned); NULL = absent.
    pub ptr: *const u8,
    /// Length of the range.
    pub len: usize,
}

impl DeclStr {
    /// The absent value: a NULL range.
    pub const NONE: DeclStr = DeclStr {
        ptr: core::ptr::null(),
        len: 0,
    };

    /// A stated string, borrowed for the life of the image.
    #[must_use]
    pub const fn new(s: &'static str) -> Self {
        DeclStr {
            ptr: s.as_ptr(),
            len: s.len(),
        }
    }

    /// A stated string that lives for the program: [`DeclStr::new`], named as
    #[must_use]
    pub const fn of(s: &'static str) -> Self {
        Self::new(s)
    }

    /// The range `len` bytes at `ptr` name (NULL = absent), unchecked: the host's and the
    /// loader's door for the memory they lend one call.
    ///
    /// # Safety
    ///
    /// Every read of the range finds `len` readable bytes at a non-NULL `ptr`, alive and unwritten
    /// for as long as that read.
    #[must_use]
    pub const unsafe fn from_raw_parts(ptr: *const u8, len: usize) -> Self {
        DeclStr { ptr, len }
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

    /// Whether the range is empty (absent or zero-length).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the range is absent (NULL).
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        self.ptr.is_null()
    }

    /// The bytes; empty when absent.
    ///
    /// # Safety
    ///
    /// The range names `len` readable bytes, alive and unwritten for `'a`: one made by
    /// [`DeclStr::new`] always does.
    #[must_use]
    pub unsafe fn bytes<'a>(&self) -> &'a [u8] {
        // SAFETY: the caller's contract.
        unsafe { crate::abi::abi_slice(self.ptr, self.len) }
    }
}

// SAFETY: a `DeclStr` is a borrowed range into the plugin image's own read-only bytes — the same
// lifetime contract (and the same reasoning) as every `*const u8` vocabulary field a plugin declares: mapped for the whole life of the loaded plugin, never mutated or freed while a decl that
// references them exists. A plane holds its lists of these in `static`s, which requires `Sync`.
unsafe impl Send for DeclStr {}
// SAFETY: see the `Send` impl above.
unsafe impl Sync for DeclStr {}

/// One envelope field: a name and its value.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct WireField {
    /// The field name (UTF-8).
    pub name: DeclStr,
    /// Its value (any bytes).
    pub value: DeclStr,
}
