// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one call record, the one entry type and the one table type (core contract 3.0, interface revision C.3).
//!
//! Every method of every kind crosses the boundary in the same shape: `Entry(inst, host, &Call, &mut RawOut)`.
//! A kind's table is an array of `Entry`; the header says how many it holds. This crate knows no kind: it
//! does not know what a method's `head`, `texts` or `blobs` mean, only how to lend them. A kind states the
//! layout of each of its methods (busbar-plugin-sdk's `kind!`), and a field added later goes at the end of
//! `head`, `texts` or `blobs`, where an older image never looks.
//!
//! `unsafe` here: the three entry fn-pointer aliases (`Entry`, `CancelFn`, `CloseFn`) and the one read of a
//! pair-list blob (`Args::pairs`).
//!
//! # Entry safety contract
//!
//! The function-pointer types cannot express the relationship between an opaque instance address, its
//! image's table and a live host handle. Before calling an entry, the host must establish:
//!
//! - The function belongs to the same admitted image as `inst`; a non-null `inst` is the still-live,
//!   correctly aligned allocation returned by that image's `Inst::into_instance`. The image stays mapped
//!   throughout the call. Null is allowed only for the header entries `describe`, `open` and `resume`
//!   (an open chain), and for `cancel` and `close`.
//! - `call` and `out` satisfy their raw-view contracts for the entire call, and `call` follows the layout
//!   the kind states for the method in that table position: every text is UTF-8, and every blob the call
//!   marks a pair list (its `pairs` mask) is the borrowed array of `Pair` itself. A Rust host can mark
//!   only that way (`Call::pairs_at` checks the blob is the list); the reader (`Args::pairs`) reads no
//!   unmarked blob as pairs, whatever the layout says.
//! - For an async start or a resume, every blob stays immutable and allocated until the chain retires;
//!   `ChainBufs` owns that storage, and `Chain::drop` cancels before its buffers are freed.
//! - A session or chain token (`Call::session`) has one active caller (I6), including cancellation and
//!   the consuming end. The host's `Session` and `Chain` require exclusive borrows and are the only code
//!   that puts a live token in a call; closing the instance cannot overlap any call.
//!
//! `host::invoke`, `cancel_raw` and `Instance::drop` are the call sites; `shim` implements the callee side.

#![allow(unsafe_code)]

use core::ffi::c_void;
use core::marker::PhantomData;

use crate::ffi::raw::{
    Bytes, ChainBytes, ChainId, Host, KindCode, Pair, RawOut, Slice, Status, Str, Token,
};

mechanism! {
/// The one call record. Passed by address, so a field appended later is never read by an older image.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Call<'a> {
    session: u64,
    mono_ns: u64,
    head: Bytes<'a>,
    texts: Slice<'a, Str<'a>>,
    blobs: Slice<'a, Bytes<'a>>,
    /// Bit `i` set: `blobs[i]` is a pair list, the borrowed `Pair` array itself (FFI-ARGS-PAIRS-UNSOUND).
    /// Decided where the call is built; a blob past bit 63 is never a pair list.
    pairs: u64,
}

/// The only entry type. Every table is an array of these; `describe`, `open` and `resume` are of it too.
// SAFETY: uphold this module's entry safety contract.
pub type Entry = for<'a> unsafe extern "C" fn(*const c_void, &'static Host, &'a Call<'a>, &'a mut RawOut) -> Status;
/// Drop a chain (bit 63 clear) or a session (bit 63 set); `inst` null = the open slab. Idempotent.
// SAFETY: uphold this module's entry safety contract. Exclude concurrent calls for this token, even
// when cancelling repeatedly; idempotence permits sequential stale calls, not concurrent live removal.
// Keep chain buffers alive until this call returns. Null selects this image's open slab.
pub type CancelFn = unsafe extern "C" fn(*const c_void, Token) -> Status;
/// Drop the instance with its chains and sessions, the plugin value last.
// SAFETY: null is a no-op. Otherwise transfer the live allocation from this image's INSTANCE answer
// exactly once, after all entries and handle borrows have ended. Nothing may access it after this call.
// Keep the image mapped through all field destructors and the allocation's release (`drop_inst`).
pub type CloseFn = unsafe extern "C" fn(*const c_void) -> Status;
}

/// Byte offset of `Call::session` (a private field), for the C header's static asserts.
pub const CALL_SESSION_AT: usize = core::mem::offset_of!(Call<'static>, session);
/// Byte offset of `Call::mono_ns`.
pub const CALL_MONO_NS_AT: usize = core::mem::offset_of!(Call<'static>, mono_ns);
/// Byte offset of `Call::head`.
pub const CALL_HEAD_AT: usize = core::mem::offset_of!(Call<'static>, head);
/// Byte offset of `Call::texts`.
pub const CALL_TEXTS_AT: usize = core::mem::offset_of!(Call<'static>, texts);
/// Byte offset of `Call::blobs`.
pub const CALL_BLOBS_AT: usize = core::mem::offset_of!(Call<'static>, blobs);
/// Byte offset of `Call::pairs` (the pair-blob mask, appended last).
pub const CALL_PAIRS_AT: usize = core::mem::offset_of!(Call<'static>, pairs);
/// The size of the call record: 64 bytes of views, then the 8-byte pair mask.
pub const CALL_SIZE: usize = 72;
const _: () = assert!(
    size_of::<Call<'static>>() == CALL_SIZE && CALL_PAIRS_AT == 64,
    "the call record is 72 bytes, the pair mask last"
);

impl<'a> Call<'a> {
    /// A call with no fields: `describe`, and any method that takes none.
    pub const EMPTY: Call<'static> = Call {
        session: 0,
        mono_ns: 0,
        head: Bytes::EMPTY,
        texts: Slice::EMPTY,
        blobs: Slice::EMPTY,
        pairs: 0,
    };
    /// A plain call (session 0). `mono_ns` is the host's one clock reading for the operation (0: none).
    /// The session of a call is never chosen by the caller: the host's `Session` and `Chain` set it.
    /// No blob is a pair list; the builder marks the ones that are with [`Call::pairs_at`].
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
    /// The same call with blob `at` marked the pair list `list`. Marked only when that blob IS `list`
    /// lent by `Bytes::of_pairs` (the same address and length), so a mark can never retype other bytes;
    /// otherwise (no such blob, another blob, `at` past 63) the call is returned unmarked there and a
    /// reader that wants pairs at `at` answers FAULT.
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
    /// The same call on session or chain `token` (the host handles only).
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
    /// The same call at another clock reading.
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
    /// The pair mask: bit `i` set when `blobs[i]` is a pair list.
    pub const fn pair_mask(&self) -> u64 {
        self.pairs
    }
    /// Whether blob `at` was marked a pair list where the call was built.
    pub const fn is_pairs(&self, at: usize) -> bool {
        at < u64::BITS as usize && self.pairs & (1u64 << at) != 0
    }
    /// The session or chain token; 0 for a plain call.
    pub const fn session(&self) -> u64 {
        self.session
    }
    /// The host's one clock reading for this operation (monotonic nanoseconds; 0 = not given).
    pub const fn mono_ns(&self) -> u64 {
        self.mono_ns
    }
    /// The method's numbers: one plain record, read by prefix.
    pub fn head(&self) -> &'a [u8] {
        self.head.get()
    }
    /// The borrowed UTF-8 fields, by position.
    pub fn texts(&self) -> &'a [Str<'a>] {
        self.texts.get()
    }
    /// The borrowed byte fields, by position.
    pub fn blobs(&self) -> &'a [Bytes<'a>] {
        self.blobs.get()
    }
}

/// What a kind's sync adapter reads a call through. Minted only by this crate's shims, inside an entry:
/// `pairs` reads only a blob the call marks a pair list, which is what makes it a safe read.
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
    /// Text `at`, or None when the caller sent fewer.
    pub fn text(&self, at: usize) -> Option<Str<'a>> {
        self.call.texts().get(at).copied()
    }
    /// Blob `at`, or None when the caller sent fewer.
    pub fn blob(&self, at: usize) -> Option<Bytes<'a>> {
        self.call.blobs().get(at).copied()
    }
    /// The blobs from `at` on (a method's trailing list of byte fields); empty when there are none.
    pub fn blobs_from(&self, at: usize) -> Slice<'a, Bytes<'a>> {
        Slice::new(self.call.blobs().get(at..).unwrap_or(&[]))
    }
    /// Blob `at` as the pair list the host marked it. None: missing, not marked a pair list where the
    /// call was built (FFI-ARGS-PAIRS-UNSOUND: request bytes are never retyped as pairs), or not a
    /// whole, aligned array.
    pub fn pairs(&self, at: usize) -> Option<Slice<'a, Pair<'a>>> {
        if !self.call.is_pairs(at) {
            return None;
        }
        let blob = self.blob(at)?;
        // SAFETY: blob `at` is marked a pair list. A Rust host marks only through `Call::pairs_at`, which
        // checks the blob is a `&'a [Pair<'a>]` lent by `Bytes::of_pairs` (same address and length); any
        // other caller of the entry marks under the module contract (a marked blob is that array). An
        // `Args` exists only inside an entry. `as_pairs` checks length and alignment itself.
        unsafe { blob.as_pairs() }
    }
}

/// What a kind's async adapter reads a call through: numbers now, bytes as chain-scoped handles. Texts
/// are not offered: nothing borrowed from the call may outlive it.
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
    /// Blob `at` as the chain keeps it, or None when the caller sent fewer.
    pub fn blob(&self, at: usize) -> Option<ChainBytes> {
        let blob = *self.call.blobs().get(at)?;
        Some(ChainBytes::of(blob, self.id))
    }
}

/// One table position, built only by `shim`'s five constructors for image `M`. Nullable in C (a null is
/// refused at admit). Not `Copy` or `Clone`: an entry cannot be lifted out of its table.
#[repr(transparent)]
pub struct Slot<M>(Option<Entry>, PhantomData<fn() -> M>);

impl<M> Slot<M> {
    pub(crate) const fn new(entry: Entry) -> Self {
        Slot(Some(entry), PhantomData)
    }
}

/// A kind table built for image `M`: `N` entries, every one `M`'s shim, in the kind's declaration order.
#[repr(transparent)]
pub struct Table<M, const N: usize>([Slot<M>; N]);

impl<M, const N: usize> Table<M, N> {
    pub const fn new(slots: [Slot<M>; N]) -> Self {
        Table(slots)
    }
    /// The first entry's address, for the header's `table`.
    pub(crate) const fn as_ptr(&self) -> *const Option<Entry> {
        self.0.as_ptr().cast()
    }
    /// How many entries the table holds (the header's `entries`).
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

/// One of the kind codes. Sealed: this crate implements it for `kind::*` only. It carries the code a
/// stamp must name and nothing else: the table of every kind has the one layout.
pub trait Kind: sealed::Kind + 'static {
    const CODE: KindCode;
}

/// The kind markers: the list of kind codes, and the only place this crate names a kind.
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

    /// FFI-ARGS-PAIRS-UNSOUND: a blob the host did not build as a pair list (request bytes) is never
    /// retyped as pairs, even when it is aligned and a whole number of pairs long. The answer is only
    /// tested for `None`; nothing is read through it.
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

    /// FFI-ARGS-PAIRS-UNSOUND: a mark binds to the very list it names. Asking to mark a blob that is not
    /// that list (other bytes, another list, a position the call does not have, a bit past 63) leaves
    /// the call unmarked there, so the reader still refuses it.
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
        // The mark survives a new clock reading, and an unmarked call stays unmarked.
        assert_eq!(call.at(5).pair_mask(), 0b1);
        assert_eq!(Call::EMPTY.pair_mask(), 0);
    }

    /// Move row 14: the record is 72 bytes, the five views where they were and the pair mask appended
    /// at 64 (busbar_plugin.h's bb_call is asserted against these by C-HEADER, field by field).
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
