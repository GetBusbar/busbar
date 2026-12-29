// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Re-exports of C-layout view, output, status, and token types from `busbar-ffi`, plus argument sealing traits.

use crate::need::ChainBytes;

pub use crate::ffi::raw::{RAW_OUT_CAP_AT, RAW_OUT_LEN_AT, RAW_OUT_PTR_AT};
pub use crate::ffi::vt::{
    CALL_BLOBS_AT, CALL_HEAD_AT, CALL_MONO_NS_AT, CALL_PAIRS_AT, CALL_SESSION_AT, CALL_SIZE,
    CALL_TEXTS_AT,
};
pub use crate::ffi::{
    Bytes, Call, Entry, HeldBytes, KindCode, Pair, RawOut, Slice, Status, Str, TOKEN_SESSION,
    Token, View,
};

/// Sealing trait for `View`, `SyncArg`, and `AsyncArg`; implemented by `kind!` for `views {}` structs.
/// Named `Seal` rather than `Sealed` so workspace macro-trait audits do not conflate it with `Sealed`.
#[doc(hidden)]
pub mod sealed {
    pub trait Seal {}
}

impl sealed::Seal for Bytes<'_> {}
impl sealed::Seal for Str<'_> {}
impl<T: View> sealed::Seal for Slice<'_, T> {}
impl sealed::Seal for Pair<'_> {}
impl sealed::Seal for u32 {}
impl sealed::Seal for u64 {}
impl<V: View> sealed::Seal for &V {}
impl sealed::Seal for ChainBytes {}

/// Sealed marker for legal sync/async kind-method arguments (rejecting non-FFI types at compile time).
/// `Token` is never a plugin-visible argument; session shims resolve it into `&mut Self::Session` / `Self::Session`.
pub trait SyncArg: sealed::Seal {}
pub trait AsyncArg: sealed::Seal {}

impl SyncArg for u32 {}
impl SyncArg for u64 {}
impl SyncArg for Bytes<'_> {}
impl SyncArg for Str<'_> {}
impl<V: View> SyncArg for &V {}

impl AsyncArg for u32 {}
impl AsyncArg for u64 {}
impl AsyncArg for ChainBytes {}

#[cfg(test)]
mod tests {
    use super::*;

    // Empty views must read empty without dereferencing their pointer (verified under Miri).
    #[test]
    fn an_empty_view_reads_empty_whatever_its_pointer() {
        assert!(Bytes::EMPTY.is_empty());
        assert_eq!(Bytes::EMPTY.get(), &[] as &[u8]);
        assert_eq!(Str::EMPTY.get(), "");
        assert!(Slice::<u64>::EMPTY.get().is_empty());
        assert!(Bytes::new(&[]).get().is_empty());
        assert_eq!(Str::new("").get(), "");
        assert!(Slice::<Pair<'_>>::new(&[]).get().is_empty());
    }

    #[test]
    fn a_view_reads_back_what_it_borrows() {
        assert_eq!(Bytes::new(b"abc").get(), b"abc");
        assert_eq!(Str::new("h\u{e9}").get(), "h\u{e9}");
        assert_eq!(Str::new("h\u{e9}").len(), 3);
        assert_eq!(Slice::new(&[1u64, 2, 3][..]).get(), &[1, 2, 3]);
        let pairs = [Pair {
            name: Str::new("accept"),
            value: Bytes::new(b"*/*"),
        }];
        let read = Slice::new(&pairs[..]).get();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].name.get(), "accept");
        assert_eq!(read[0].value.get(), b"*/*");
        // The empty constructors never hand out null (busbar-ffi pins the pointer itself).
        assert!(Bytes::new(&[]).is_empty());
        assert!(Bytes::EMPTY.is_empty());
    }
}
