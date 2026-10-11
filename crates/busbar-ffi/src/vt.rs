// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Kind-agnostic call record, entry function pointers, and vtable layout.
//!
//! # Entry safety contract
//!
//! Callers of `Entry`, `CancelFn`, and `CloseFn` must guarantee:
//! - The function belongs to the same admitted image as `inst`; non-null `inst` is a live `Inst` from that image.
//! - `call` and `out` remain valid for the call, texts are UTF-8, and any blob marked in `Call::pairs` is a valid `&[Pair]`.
//! - An async start's blobs stay immutable and allocated until the chain retires; a resume's until that chain's next
//!   resume returns or the chain retires.
//! - Each live session or chain token has at most one concurrent caller; `close` never overlaps any call.

use core::ffi::c_void;
use core::marker::PhantomData;

use crate::raw::{
    Bytes, ChainBytes, ChainId, Host, KindCode, Pair, RawOut, Slice, Status, Str, Token,
};

mechanism! {
/// ABI call record passed by reference so appended fields are ignored by older plugins.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Call<'a> {
    session: u64,
    mono_ns: u64,
    head: Bytes<'a>,
    texts: Slice<'a, Str<'a>>,
    blobs: Slice<'a, Bytes<'a>>,
    /// Bit `i` marks `blobs[i]` as a valid `Pair` array (blobs >= 64 cannot be marked).
    pairs: u64,
}

/// Generic plugin entry point shared by all vtable methods and `describe`/`open`/`resume`.
// SAFETY: uphold this module's entry safety contract.
pub type Entry = for<'a> unsafe extern "C" fn(*const c_void, &'static Host, &'a Call<'a>, &'a mut RawOut) -> Status;
/// Idempotently cancels a chain (bit 63 clear) or session (bit 63 set); null `inst` targets the open slab.
// SAFETY: uphold the entry contract, serialize calls per token, and keep chain buffers alive until return.
pub type CancelFn = unsafe extern "C" fn(*const c_void, Token) -> Status;
/// Drops the instance (chains, sessions, then plugin); null is a no-op.
// SAFETY: transfer the live instance allocation once after all entries and borrows end while the image stays mapped.
pub type CloseFn = unsafe extern "C" fn(*const c_void) -> Status;
}

// Private field offsets for C header static assertions.
pub const CALL_SESSION_AT: usize = core::mem::offset_of!(Call<'static>, session);
pub const CALL_MONO_NS_AT: usize = core::mem::offset_of!(Call<'static>, mono_ns);
pub const CALL_HEAD_AT: usize = core::mem::offset_of!(Call<'static>, head);
pub const CALL_TEXTS_AT: usize = core::mem::offset_of!(Call<'static>, texts);
pub const CALL_BLOBS_AT: usize = core::mem::offset_of!(Call<'static>, blobs);
pub const CALL_PAIRS_AT: usize = core::mem::offset_of!(Call<'static>, pairs);
pub const CALL_SIZE: usize = 72;
const _: () = assert!(
    size_of::<Call<'static>>() == CALL_SIZE && CALL_PAIRS_AT == 64,
    "the call record is 72 bytes, the pair mask last"
);

impl<'a> Call<'a> {
    pub const EMPTY: Call<'static> = Call {
        session: 0,
        mono_ns: 0,
        head: Bytes::EMPTY,
        texts: Slice::EMPTY,
        blobs: Slice::EMPTY,
        pairs: 0,
    };
    /// Builds a sessionless call. Mark pair-list blobs with [`Call::pairs_at`].
    pub const fn new(
        mono_ns: u64,
        head: &'a [u8],
        texts: &'a [Str<'a>],
        blobs: &'a [Bytes<'a>],
    ) -> Self {
        Call {
            session: 0,
            mono_ns,
            head: Bytes::new(head),
            texts: Slice::new(texts),
            blobs: Slice::new(blobs),
            pairs: 0,
        }
    }
    /// Marks blob `at` as a pair list only if its pointer and length match `list`.
    pub fn pairs_at(&self, at: usize, list: &'a [Pair<'a>]) -> Call<'a> {
        let lent = Bytes::of_pairs(list);
        let is_list = self
            .blobs()
            .get(at)
            .is_some_and(|blob| blob.addr() == lent.addr() && blob.len() == lent.len());
        let bit = u32::try_from(at)
            .ok()
            .and_then(|at| 1u64.checked_shl(at))
            .filter(|_| is_list)
            .unwrap_or(0);
        Call {
            pairs: self.pairs | bit,
            ..*self
        }
    }
    #[cfg(feature = "host")]
    pub(crate) const fn on(&self, token: Token) -> Call<'a> {
        Call {
            session: token,
            mono_ns: self.mono_ns,
            head: self.head,
            texts: self.texts,
            blobs: self.blobs,
            pairs: self.pairs,
        }
    }
    pub const fn at(&self, mono_ns: u64) -> Call<'a> {
        Call {
            session: self.session,
            mono_ns,
            head: self.head,
            texts: self.texts,
            blobs: self.blobs,
            pairs: self.pairs,
        }
    }
    pub const fn pair_mask(&self) -> u64 {
        self.pairs
    }
    pub const fn is_pairs(&self, at: usize) -> bool {
        at < u64::BITS as usize && self.pairs & (1u64 << at) != 0
    }
    pub const fn session(&self) -> u64 {
        self.session
    }
    pub const fn mono_ns(&self) -> u64 {
        self.mono_ns
    }
    pub fn head(&self) -> &'a [u8] {
        self.head.get()
    }
    pub fn texts(&self) -> &'a [Str<'a>] {
        self.texts.get()
    }
    pub fn blobs(&self) -> &'a [Bytes<'a>] {
        self.blobs.get()
    }
}

/// Safe synchronous call argument view constructed by entry shims.
#[derive(Clone, Copy)]
pub struct Args<'a> {
    call: &'a Call<'a>,
}

impl<'a> Args<'a> {
    pub(crate) const fn new(call: &'a Call<'a>) -> Self {
        Args { call }
    }
    pub const fn mono_ns(&self) -> u64 {
        self.call.mono_ns
    }
    pub fn head(&self) -> &'a [u8] {
        self.call.head()
    }
    pub fn text(&self, at: usize) -> Option<Str<'a>> {
        self.call.texts().get(at).copied()
    }
    pub fn blob(&self, at: usize) -> Option<Bytes<'a>> {
        self.call.blobs().get(at).copied()
    }
    pub fn blobs_from(&self, at: usize) -> Slice<'a, Bytes<'a>> {
        Slice::new(self.call.blobs().get(at..).unwrap_or(&[]))
    }
    /// Returns blob `at` as a `Pair` slice only when marked in `Call::pairs` and properly aligned.
    pub fn pairs(&self, at: usize) -> Option<Slice<'a, Pair<'a>>> {
        if !self.call.is_pairs(at) {
            return None;
        }
        let blob = self.blob(at)?;
        // SAFETY: `Call::pairs` bit `at` is set only for blobs verified as `&'a [Pair<'a>]` (via
        // `Call::pairs_at` or the entry contract); `as_pairs` also checks length and alignment.
        unsafe { blob.as_pairs() }
    }
}

/// Async call argument view; blobs are wrapped in `ChainBytes` so borrowed call slices cannot escape.
pub struct ChainArgs<'a> {
    call: &'a Call<'a>,
    id: &'a ChainId,
}

impl<'a> ChainArgs<'a> {
    pub(crate) const fn new(call: &'a Call<'a>, id: &'a ChainId) -> Self {
        ChainArgs { call, id }
    }
    pub const fn mono_ns(&self) -> u64 {
        self.call.mono_ns
    }
    pub fn head(&self) -> &'a [u8] {
        self.call.head()
    }
    pub fn blob(&self, at: usize) -> Option<ChainBytes> {
        let blob = *self.call.blobs().get(at)?;
        Some(ChainBytes::of(blob, self.id))
    }
}

/// Non-copyable vtable slot bound to image `M`.
#[repr(transparent)]
pub struct Slot<M>(Option<Entry>, PhantomData<fn() -> M>);

impl<M> Slot<M> {
    pub(crate) const fn new(entry: Entry) -> Self {
        Slot(Some(entry), PhantomData)
    }
}

/// Fixed-size kind vtable for image `M`.
#[repr(transparent)]
pub struct Table<M, const N: usize>([Slot<M>; N]);

impl<M, const N: usize> Table<M, N> {
    pub const fn new(slots: [Slot<M>; N]) -> Self {
        Table(slots)
    }
    pub(crate) const fn as_ptr(&self) -> *const Option<Entry> {
        self.0.as_ptr().cast()
    }
    pub const fn len(&self) -> usize {
        N
    }
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
}

mod sealed {
    pub trait Kind {}
}

/// Sealed marker trait binding a plugin kind type to its `KindCode`.
pub trait Kind: sealed::Kind + 'static {
    const CODE: KindCode;
}

/// Marker types for each plugin kind.
pub mod kind {
    use super::{Kind, KindCode, sealed};

    pub struct Store;
    impl sealed::Kind for Store {}
    impl Kind for Store {
        const CODE: KindCode = KindCode::Store;
    }

    pub struct Secret;
    impl sealed::Kind for Secret {}
    impl Kind for Secret {
        const CODE: KindCode = KindCode::Secret;
    }

    pub struct Auth;
    impl sealed::Kind for Auth {}
    impl Kind for Auth {
        const CODE: KindCode = KindCode::Auth;
    }

    pub struct Hook;
    impl sealed::Kind for Hook {}
    impl Kind for Hook {
        const CODE: KindCode = KindCode::Hook;
    }

    pub struct Export;
    impl sealed::Kind for Export {}
    impl Kind for Export {
        const CODE: KindCode = KindCode::Export;
    }

    pub struct Plane;
    impl sealed::Kind for Plane {}
    impl Kind for Plane {
        const CODE: KindCode = KindCode::Plane;
    }

    pub struct Transport;
    impl sealed::Kind for Transport {}
    impl Kind for Transport {
        const CODE: KindCode = KindCode::Transport;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_lends_what_it_was_built_from() {
        let head = 7u32.to_le_bytes();
        let texts = [Str::new("a"), Str::new("b")];
        let pairs = [Pair {
            name: Str::new("accept"),
            value: Bytes::new(b"*/*"),
        }];
        let blobs = [Bytes::new(b"body"), Bytes::of_pairs(&pairs)];
        let call = Call::new(9, &head, &texts, &blobs).pairs_at(1, &pairs);
        assert_eq!((call.session(), call.mono_ns()), (0, 9));
        assert_eq!(call.pair_mask(), 0b10);
        let args = Args::new(&call);
        assert_eq!(args.head(), &head);
        assert_eq!(args.text(1).map(Str::get), Some("b"));
        assert!(args.text(2).is_none());
        assert_eq!(args.blob(0).map(Bytes::get), Some(&b"body"[..]));
        let read = args.pairs(1).map(Slice::get).unwrap_or(&[]);
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].name.get(), "accept");
        assert_eq!(read[0].value.get(), b"*/*");
        assert_eq!(args.blobs_from(1).len(), 1);
        assert!(args.blobs_from(5).is_empty());
        assert!(Call::EMPTY.head().is_empty());
    }

    #[test]
    fn pairs_refuses_a_blob_the_host_did_not_mark_as_a_pair_list() {
        #[repr(C, align(8))]
        struct Aligned([u8; 64]);
        let mut request = Aligned([b' '; 64]);
        let line = b"GET /admin HTTP/1.1\r\nHost: victim\r\nX-Forwarded-For: 1.2.3.4\r\n";
        request.0[..line.len()].copy_from_slice(line);
        assert!(request.0.len().is_multiple_of(size_of::<Pair<'static>>()));
        let blobs = [Bytes::new(&request.0)];
        let call = Call::new(0, &[], &[], &blobs);
        let args = Args::new(&call);
        assert_eq!(args.blob(0).map(Bytes::len), Some(64));
        assert!(
            args.pairs(0).is_none(),
            "an unmarked request blob was retyped as pointer-and-length pairs"
        );
    }

    #[test]
    fn a_pair_mark_is_set_only_on_the_blob_that_is_the_list() {
        let pairs = [Pair {
            name: Str::new("accept"),
            value: Bytes::new(b"*/*"),
        }];
        let other = [Pair {
            name: Str::new("host"),
            value: Bytes::new(b"victim"),
        }];
        let blobs = [Bytes::of_pairs(&pairs), Bytes::new(b"body")];
        let call = Call::new(0, &[], &[], &blobs)
            .pairs_at(0, &other)
            .pairs_at(1, &pairs)
            .pairs_at(2, &pairs)
            .pairs_at(64, &pairs);
        assert_eq!(
            call.pair_mask(),
            0,
            "no blob is the list it was asked to be"
        );
        assert!(Args::new(&call).pairs(0).is_none());
        let call = call.pairs_at(0, &pairs);
        assert_eq!(call.pair_mask(), 0b1);
        assert!(call.is_pairs(0) && !call.is_pairs(1) && !call.is_pairs(64));
        let args = Args::new(&call);
        assert_eq!(args.pairs(0).map(Slice::len), Some(1));
        assert!(args.pairs(1).is_none());
        assert_eq!(call.at(5).pair_mask(), 0b1);
        assert_eq!(Call::EMPTY.pair_mask(), 0);
    }

    #[test]
    fn the_call_record_is_72_bytes_with_the_pair_mask_last() {
        assert_eq!(size_of::<Call<'static>>(), CALL_SIZE);
        assert_eq!(CALL_SIZE, 72);
        assert_eq!(
            [
                CALL_SESSION_AT,
                CALL_MONO_NS_AT,
                CALL_HEAD_AT,
                CALL_TEXTS_AT,
                CALL_BLOBS_AT,
                CALL_PAIRS_AT
            ],
            [0, 8, 16, 32, 48, 64]
        );
        assert_eq!(align_of::<Call<'static>>(), 8);
    }
}
