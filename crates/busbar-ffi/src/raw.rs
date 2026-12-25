// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared C-layout FFI value types (`Bytes`, `Str`, `Slice`, `RawOut`, `Host`, `ChainBytes`, `HeldBytes`).

use core::cell::Cell;
use core::marker::PhantomData;
use core::ptr::NonNull;

mechanism! {
/// Borrowed byte slice (`{ptr, 0}` with any `ptr` is valid empty; `get` checks `len == 0` first).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bytes<'a> { ptr: Shared<u8>, len: usize, _l: PhantomData<&'a [u8]> }

/// Borrowed UTF-8 string view (producer guarantees UTF-8; core re-validates on conversion).
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Str<'a>(Bytes<'a>);

/// Borrowed slice of `T: View` under the same empty-slice rule as [`Bytes`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Slice<'a, T: View> { ptr: Shared<T>, len: usize, _l: PhantomData<&'a [T]> }

/// Name/value pair (headers, query parameters, claims).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pair<'a> { pub name: Str<'a>, pub value: Bytes<'a> }

/// Caller-owned answer buffer (`cap >= RawOut::MIN`); callee writes `[len, cap)` and updates `len`.
#[repr(C)]
pub struct RawOut { ptr: *mut u8, len: usize, cap: usize }

/// Status code returned by every ABI entry.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status(pub u32);

/// Generation-tagged handle: bit 63 = session flag, bits 32..=62 = generation (non-zero), bits 0..=31 = index.
pub type Token = u64;
pub const TOKEN_SESSION: u64 = 1 << 63;

#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum KindCode { Store = 1, Secret = 2, Auth = 3, Hook = 4, Export = 5, Plane = 6, Transport = 7 }

/// Opaque host context word branded with entry lifetime `'e`.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Ctx<'e> { word: usize, _e: PhantomData<&'e EntryScope<'e>> }

/// Host-lent slice in the thread's crypto arena, branded to `'e` so it cannot escape `Host::scoped`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawLent<'e> { ptr: *const u8, len: usize, _e: PhantomData<&'e [u8]> }

/// Return value for `random` and `crypto`; `out` is empty on non-OK status.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CryptoRet<'e> { pub status: u32, pub _r: u32, pub out: RawLent<'e> }

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CryptoReq<'a> {
    pub alg: u32, pub key_form: u32, pub param: u64,
    pub key: Bytes<'a>, pub data: Bytes<'a>, pub aux: Bytes<'a>, pub aad: Bytes<'a>,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DeploymentId(pub [u8; 16]);

/// Host callback table (nullable function pointers; `None` falls back to default/error behavior).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HostFns {
    pub now: Option<for<'e> extern "C" fn(Ctx<'e>) -> u64>,
    pub mono: Option<for<'e> extern "C" fn(Ctx<'e>) -> u64>,
    pub random: Option<for<'e> extern "C" fn(Ctx<'e>, usize) -> CryptoRet<'e>>,
    pub crypto: Option<for<'e, 'a> extern "C" fn(Ctx<'e>, &CryptoReq<'a>) -> CryptoRet<'e>>,
    pub log: Option<for<'e, 'a> extern "C" fn(Ctx<'e>, u32, u32, Str<'a>)>,
    pub log_level: Option<for<'e> extern "C" fn(Ctx<'e>) -> u32>,
    pub grow: Option<for<'e, 'o> extern "C" fn(Ctx<'e>, &'o mut RawOut, usize) -> bool>,
    pub deployment: Option<for<'e> extern "C" fn(Ctx<'e>) -> DeploymentId>,
    /// Kind-specific host service: `id = (kind_code << 32) | service_num`; unknown IDs return FAULT.
    pub service: Option<for<'e, 'a, 'o> extern "C" fn(Ctx<'e>, u64, &'a crate::vt::Call<'a>, &'o mut RawOut) -> Status>,
}

/// Prefix-versioned host callback table passed to plugins as `&'static Host`.
#[repr(C)]
pub struct Host { size: u32, count: u32, ctx: usize, fns: HostFns }
}

/// Read-only, non-owning pointer providing structural `Send`/`Sync` for ABI views and headers.
#[repr(transparent)]
pub struct Shared<T>(*const T);

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for Shared<T> {}

impl<T> Shared<T> {
    pub const fn new(p: *const T) -> Self {
        Shared(p)
    }
    pub const fn get(self) -> *const T {
        self.0
    }
}

// SAFETY: `Shared<T>` targets memory immutable for its view's lifetime and read only through `&[T]`.
unsafe impl<T: Sync> Send for Shared<T> {}
// SAFETY: same as `Send`; sharing exposes only shared reads of `T`.
unsafe impl<T: Sync> Sync for Shared<T> {}

/// Invariant lifetime brand minted solely by `Host::scoped`.
pub struct EntryScope<'e>(PhantomData<*mut &'e ()>);

pub(crate) mod seal {
    pub trait Sealed {}
}

// Private field offsets for C header static assertions.
pub const RAW_OUT_PTR_AT: usize = core::mem::offset_of!(RawOut, ptr);
pub const RAW_OUT_LEN_AT: usize = core::mem::offset_of!(RawOut, len);
pub const RAW_OUT_CAP_AT: usize = core::mem::offset_of!(RawOut, cap);
pub const HOST_CTX_AT: usize = core::mem::offset_of!(Host, ctx);
pub const HOST_FNS_AT: usize = core::mem::offset_of!(Host, fns);

/// Sealed marker trait for C-layout types permitted inside [`Slice`].
pub trait View: Copy + seal::Sealed {}

impl seal::Sealed for Bytes<'_> {}
impl seal::Sealed for Str<'_> {}
impl<T: View> seal::Sealed for Slice<'_, T> {}
impl seal::Sealed for Pair<'_> {}
impl seal::Sealed for u32 {}
impl seal::Sealed for u64 {}
impl View for Bytes<'_> {}
impl View for Str<'_> {}
impl<T: View> View for Slice<'_, T> {}
impl View for Pair<'_> {}
impl View for u32 {}
impl View for u64 {}

impl<'a> Bytes<'a> {
    pub const EMPTY: Bytes<'static> = Bytes {
        ptr: Shared::new(NonNull::<u8>::dangling().as_ptr().cast_const()),
        len: 0,
        _l: PhantomData,
    };
    pub const fn new(s: &'a [u8]) -> Self {
        Bytes {
            ptr: Shared::new(s.as_ptr()),
            len: s.len(),
            _l: PhantomData,
        }
    }
    /// Returns the borrowed slice (`len == 0` returns `&[]` without touching `ptr`).
    pub fn get(self) -> &'a [u8] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: non-empty `Bytes<'a>` originates from `&'a [u8]`, a valid ABI caller, or a live
        // `HeldBytes` borrow retained by the host until drop.
        unsafe { core::slice::from_raw_parts(self.ptr.get(), self.len) }
    }
    /// Reinterprets a `Pair` slice as a call blob (mark with `Call::pairs_at` before passing).
    pub const fn of_pairs(pairs: &'a [Pair<'a>]) -> Bytes<'a> {
        Bytes {
            ptr: Shared::new(pairs.as_ptr().cast()),
            len: size_of_val(pairs),
            _l: PhantomData,
        }
    }
    /// # Safety
    /// Must be empty or originate from `of_pairs` (or an aligned, valid `&'a [Pair<'a>]` with UTF-8 names).
    pub(crate) unsafe fn as_pairs(self) -> Option<Slice<'a, Pair<'a>>> {
        let each = size_of::<Pair<'static>>();
        if self.len == 0 {
            return Some(Slice::EMPTY);
        }
        if !self.len.is_multiple_of(each)
            || !self
                .ptr
                .get()
                .addr()
                .is_multiple_of(align_of::<Pair<'static>>())
        {
            return None;
        }
        Some(Slice {
            ptr: Shared::new(self.ptr.get().cast()),
            len: self.len / each,
            _l: PhantomData,
        })
    }
    pub(crate) fn addr(self) -> usize {
        self.ptr.get().addr()
    }
    /// A view as only a broken or hostile peer states one: any pointer, any length. Never read.
    #[cfg(test)]
    #[cfg(all(feature = "host", not(loom)))]
    pub(crate) const fn stated(ptr: *const u8, len: usize) -> Bytes<'static> {
        Bytes {
            ptr: Shared::new(ptr),
            len,
            _l: PhantomData,
        }
    }
    #[cfg(feature = "host")]
    pub fn span(self) -> (usize, usize) {
        (self.ptr.get().addr(), self.len)
    }
    pub const fn len(self) -> usize {
        self.len
    }
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

impl<'a> Str<'a> {
    pub const EMPTY: Str<'static> = Str(Bytes::EMPTY);
    pub const fn new(s: &'a str) -> Self {
        Str(Bytes::new(s.as_bytes()))
    }
    pub fn get(self) -> &'a str {
        let bytes = self.0.get();
        // SAFETY: `Str` is constructed only from `&'a str` or a contract-conforming UTF-8 caller.
        unsafe { core::str::from_utf8_unchecked(bytes) }
    }
    pub const fn bytes(self) -> Bytes<'a> {
        self.0
    }
    pub const fn len(self) -> usize {
        self.0.len()
    }
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

impl<'a, T: View> Slice<'a, T> {
    pub const EMPTY: Self = Slice {
        ptr: Shared::new(NonNull::<T>::dangling().as_ptr().cast_const()),
        len: 0,
        _l: PhantomData,
    };
    pub const fn new(s: &'a [T]) -> Self {
        Slice {
            ptr: Shared::new(s.as_ptr()),
            len: s.len(),
            _l: PhantomData,
        }
    }
    pub fn get(self) -> &'a [T] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: non-empty `Slice<'a, T>` points to `len` aligned, valid `T: View` values for `'a`.
        unsafe { core::slice::from_raw_parts(self.ptr.get(), self.len) }
    }
    pub const fn len(self) -> usize {
        self.len
    }
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

impl Status {
    pub const OK: Status = Status(0);
    pub const REFUSED: Status = Status(1);
    pub const FAILED: Status = Status(2);
    pub const NEED: Status = Status(3);
    pub const FAULT: Status = Status(4);
}

impl KindCode {
    pub const ALL: [KindCode; 7] = [
        KindCode::Store,
        KindCode::Secret,
        KindCode::Auth,
        KindCode::Hook,
        KindCode::Export,
        KindCode::Plane,
        KindCode::Transport,
    ];
    pub const fn from_raw(raw: u32) -> Option<KindCode> {
        match raw {
            1 => Some(KindCode::Store),
            2 => Some(KindCode::Secret),
            3 => Some(KindCode::Auth),
            4 => Some(KindCode::Hook),
            5 => Some(KindCode::Export),
            6 => Some(KindCode::Plane),
            7 => Some(KindCode::Transport),
            _ => None,
        }
    }
    pub const fn word(self) -> &'static str {
        match self {
            KindCode::Store => "store",
            KindCode::Secret => "secret",
            KindCode::Auth => "auth",
            KindCode::Hook => "hook",
            KindCode::Export => "export",
            KindCode::Plane => "plane",
            KindCode::Transport => "transport",
        }
    }
}

impl RawOut {
    /// Minimum caller answer buffer size (fits a fixed failure record); larger outputs use `grow`.
    pub const MIN: usize = 80;
    pub fn over(buf: &mut [u8]) -> RawOut {
        RawOut {
            ptr: buf.as_mut_ptr(),
            len: 0,
            cap: buf.len(),
        }
    }
    /// An answer block as only a broken or hostile peer states one.
    #[cfg(test)]
    #[cfg(all(feature = "host", not(loom)))]
    pub(crate) const fn stated(ptr: *mut u8, len: usize, cap: usize) -> RawOut {
        RawOut { ptr, len, cap }
    }
    #[cfg(feature = "host")]
    pub(crate) fn repoint(&mut self, buf: &mut [u8]) {
        self.ptr = buf.as_mut_ptr();
        self.cap = buf.len();
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn cap(&self) -> usize {
        self.cap
    }
    #[cfg(feature = "host")]
    pub(crate) fn identity(&self) -> usize {
        core::ptr::from_ref(self).addr()
    }
}

/// Plugin-side write handle over a host [`RawOut`] buffer; grows via `HostFns::grow`.
pub struct Out<'call> {
    raw: &'call mut RawOut,
    host: &'static Host,
    closed: Option<&'call mut bool>,
}

macro_rules! ffi_one { ($($item:item)*) => { $($item)* }; }

impl<'call> Out<'call> {
    ffi_one! {
        pub(crate) fn new(raw: &'call mut RawOut, host: &'static Host) -> Self { Out { raw, host, closed: None } }
        pub(crate) fn with_close(raw: &'call mut RawOut, host: &'static Host, closed: &'call mut bool) -> Self { Out { raw, host, closed: Some(closed) } }
        pub fn host(&self) -> &'static Host { self.host }
        pub fn reborrow(&mut self) -> Out<'_> { Out { raw: &mut *self.raw, host: self.host, closed: self.closed.as_deref_mut() } }
        /// Marks the session a plane opener is creating as already retired (`FINISH_CLOSED`) so the entry shim
        /// drops it before returning `Status::OK` (skipping a separate `end`/`cancel` call). A later session call
        /// retires by the record it writes, and no other kind retires a session this way.
        pub fn mark_session_closed(&mut self) { if let Some(closed) = self.closed.as_deref_mut() { *closed = true; } }
        /// True if [`Self::mark_session_closed`] was invoked on this output handle or a reborrow.
        pub(crate) fn is_session_closed(&self) -> bool { self.closed.as_deref().copied().unwrap_or(false) }
        pub fn written(&self) -> usize { self.raw.len }
        /// True if the current buffer has at least `need` free bytes without growing.
        #[inline]
        pub fn has_room(&self, need: usize) -> bool { self.raw.cap.saturating_sub(self.raw.len) >= need }
        /// Ensures room for `need` additional bytes via `HostFns::grow`; returns false if capacity is exhausted.
        pub fn room(&mut self, need: usize) -> bool { if self.has_room(need) { return true; } let Some(grow) = self.host.fns.grow else { return false; }; let host = self.host; let raw = &mut *self.raw; host.scoped(|ctx| grow(ctx, raw, need)) && self.raw.cap.saturating_sub(self.raw.len) >= need }
        /// Appends `bytes`, growing if needed; returns false without writing if capacity is exhausted.
        pub fn append(&mut self, bytes: &[u8]) -> bool { self.append_with(bytes, false) }
        /// Appends secret `bytes` byte by byte (avoiding `memcpy`/SIMD staging), growing if needed.
        pub fn append_secret(&mut self, bytes: &[u8]) -> bool { self.append_with(bytes, true) }
    }
    fn append_with(&mut self, bytes: &[u8], secret: bool) -> bool {
        if !self.room(bytes.len()) {
            return false;
        }
        if bytes.is_empty() {
            return true;
        }
        // The host answers into blocks a plugin built: null storage has no room, whatever its `cap` says.
        if self.raw.ptr.is_null() {
            return false;
        }
        let at = self.raw.len;
        // SAFETY: `room` ensured `cap - len >= bytes.len()` in caller-owned, non-null writable storage;
        // `MaybeUninit<u8>` requires no prior initialization, and `bytes` is a distinct borrow.
        let dst = unsafe {
            core::slice::from_raw_parts_mut(
                self.raw
                    .ptr
                    .wrapping_add(at)
                    .cast::<core::mem::MaybeUninit<u8>>(),
                bytes.len(),
            )
        };
        if secret {
            copy_secret_uninit(dst, bytes);
        } else {
            dst.write_copy_of_slice(bytes);
        }
        self.raw.len = at + bytes.len();
        true
    }
    /// Overwrites already-written bytes starting at `at`.
    pub fn patch(&mut self, at: usize, bytes: &[u8]) -> bool {
        let Some(end) = at.checked_add(bytes.len()) else {
            return false;
        };
        if end > self.raw.len {
            return false;
        }
        match self.view().get_mut(at..end) {
            Some(dst) => {
                dst.copy_from_slice(bytes);
                true
            }
            None => false,
        }
    }
    /// Truncates to `len`, zeroing the discarded tail so sensitive output is not left in the buffer.
    pub fn truncate(&mut self, len: usize) {
        let old = self.raw.len;
        if len >= old {
            return;
        }
        // An answer cut back, as for a failure, no longer closes the session it had marked.
        if let Some(closed) = self.closed.as_deref_mut() {
            *closed = false;
        }
        if let Some(cut) = self.view().get_mut(len..old) {
            cut.fill(0);
            core::hint::black_box(&*cut);
        }
        self.raw.len = len;
    }
    /// Removes a leading `prefix`-byte reservation (e.g. an unused opener `TOKEN` slot),
    /// shifting the remaining answer to offset 0 and zeroing the discarded tail.
    pub(crate) fn drop_reserved_prefix(&mut self, prefix: usize) {
        let old = self.raw.len;
        if prefix == 0 || prefix > old {
            return;
        }
        let rest = old - prefix;
        if let Some(buf) = self.view().get_mut(..old) {
            shift_secret_front(buf, prefix, old);
            buf[rest..old].fill(0);
            core::hint::black_box(&buf[rest..old]);
        }
        self.raw.len = rest;
    }
    pub(crate) fn written_bytes(&mut self) -> &[u8] {
        self.view()
    }
    fn view(&mut self) -> &mut [u8] {
        if self.raw.len == 0 || self.raw.ptr.is_null() || self.raw.len > self.raw.cap {
            return &mut [];
        }
        // SAFETY: `[0, len)` was initialized by `append` (and preserved across `grow`) inside
        // exclusively borrowed caller storage that outlives `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.raw.ptr, self.raw.len) }
    }
}

ffi_one! {
    #[cfg(any(test, feature = "test-support"))] std::thread_local! { static SECRET_COPIED: Cell<usize> = const { Cell::new(0) }; }
    #[cfg(any(test, feature = "test-support"))] fn note_secret_copied(n: usize) { SECRET_COPIED.with(|c| c.set(c.get().saturating_add(n))); }
    #[cfg(not(any(test, feature = "test-support")))] const fn note_secret_copied(_: usize) {}
    /// Bytes moved through FFI protected byte-copy/shift helpers on this thread (test observation only).
    #[cfg(any(test, feature = "test-support"))] #[must_use] pub fn secret_copied_bytes() -> usize { SECRET_COPIED.with(Cell::get) }
    #[cfg(any(test, feature = "test-support"))] pub fn reset_secret_copied_bytes() { SECRET_COPIED.with(|c| c.set(0)); }
    #[inline(never)] fn copy_secret_uninit(dst: &mut [core::mem::MaybeUninit<u8>], src: &[u8]) { use core::sync::atomic::{Ordering::SeqCst, compiler_fence}; #[inline(always)] fn copy_w(d: &mut [core::mem::MaybeUninit<u8>; 8], s: &[u8; 8]) { let w = u64::from_ne_bytes(*s); compiler_fence(SeqCst); d.write_copy_of_slice(&w.to_ne_bytes()); compiler_fence(SeqCst); } let n = dst.len().min(src.len()); note_secret_copied(n); if n >= 8 { let (dc32, dr32) = dst[..n].as_chunks_mut::<32>(); let (sc32, sr32) = src[..n].as_chunks::<32>(); for (d, s) in dc32.iter_mut().zip(sc32) { if let ([d0, d1, d2, d3], [s0, s1, s2, s3]) = (d.as_chunks_mut::<8>().0, s.as_chunks::<8>().0) { copy_w(d0, s0); copy_w(d1, s1); copy_w(d2, s2); copy_w(d3, s3); } } let (dc8, dr8) = dr32.as_chunks_mut::<8>(); let (sc8, _) = sr32.as_chunks::<8>(); for (d, s) in dc8.iter_mut().zip(sc8) { copy_w(d, s); } if !dr8.is_empty() { if let (Ok(d), Ok(s)) = (<&mut [core::mem::MaybeUninit<u8>; 8]>::try_from(&mut dst[n - 8..n]), <&[u8; 8]>::try_from(&src[n - 8..n])) { copy_w(d, s); } } return; } for (slot, &byte) in dst[..n].iter_mut().zip(&src[..n]) { compiler_fence(SeqCst); slot.write(byte); compiler_fence(SeqCst); } }
    #[cfg(feature = "host")] #[inline(never)] pub(crate) fn copy_secret_bytes(dst: &mut [u8], src: &[u8]) { use core::sync::atomic::{Ordering::SeqCst, compiler_fence}; #[inline(always)] fn copy_w(d: &mut [u8; 8], s: &[u8; 8]) { let w = u64::from_ne_bytes(*s); compiler_fence(SeqCst); *d = w.to_ne_bytes(); compiler_fence(SeqCst); } let n = dst.len().min(src.len()); note_secret_copied(n); if n >= 8 { let (dc32, dr32) = dst[..n].as_chunks_mut::<32>(); let (sc32, sr32) = src[..n].as_chunks::<32>(); for (d, s) in dc32.iter_mut().zip(sc32) { if let ([d0, d1, d2, d3], [s0, s1, s2, s3]) = (d.as_chunks_mut::<8>().0, s.as_chunks::<8>().0) { copy_w(d0, s0); copy_w(d1, s1); copy_w(d2, s2); copy_w(d3, s3); } } let (dc8, dr8) = dr32.as_chunks_mut::<8>(); let (sc8, _) = sr32.as_chunks::<8>(); for (d, s) in dc8.iter_mut().zip(sc8) { copy_w(d, s); } if !dr8.is_empty() { if let (Ok(d), Ok(s)) = (<&mut [u8; 8]>::try_from(&mut dst[n - 8..n]), <&[u8; 8]>::try_from(&src[n - 8..n])) { copy_w(d, s); } } return; } for (to, &byte) in dst[..n].iter_mut().zip(&src[..n]) { compiler_fence(SeqCst); *to = byte; compiler_fence(SeqCst); } }
    #[inline(never)] fn shift_secret_front(buf: &mut [u8], prefix: usize, end: usize) { use core::sync::atomic::{Ordering::SeqCst, compiler_fence}; let end = end.min(buf.len()); let len = end.saturating_sub(prefix); note_secret_copied(len); if prefix == 0 || len == 0 { return; } if prefix >= 8 && len >= 8 { let tail = if !len.is_multiple_of(8) { <&[u8; 8]>::try_from(&buf[end - 8..end]).ok().map(|s| { let w = u64::from_ne_bytes(*s); compiler_fence(SeqCst); w }) } else { None }; let mut at = prefix; while at + 32 <= end { for step in 0..4 { let (sa, da) = (at + step * 8, at + step * 8 - prefix); if let Ok(s) = <&[u8; 8]>::try_from(&buf[sa..sa + 8]) { let w = u64::from_ne_bytes(*s); compiler_fence(SeqCst); if let Ok(d) = <&mut [u8; 8]>::try_from(&mut buf[da..da + 8]) { *d = w.to_ne_bytes(); compiler_fence(SeqCst); } } } at += 32; } while at + 8 <= end { let da = at - prefix; if let Ok(s) = <&[u8; 8]>::try_from(&buf[at..at + 8]) { let w = u64::from_ne_bytes(*s); compiler_fence(SeqCst); if let Ok(d) = <&mut [u8; 8]>::try_from(&mut buf[da..da + 8]) { *d = w.to_ne_bytes(); compiler_fence(SeqCst); } } at += 8; } if let Some(w) = tail { if let Ok(d) = <&mut [u8; 8]>::try_from(&mut buf[len - 8..len]) { *d = w.to_ne_bytes(); compiler_fence(SeqCst); } } return; } for at in prefix..end { let b = buf[at]; compiler_fence(SeqCst); buf[at - prefix] = b; compiler_fence(SeqCst); } }
}

impl<'e> Ctx<'e> {
    pub fn word(self) -> usize {
        self.word
    }
}

impl<'e> RawLent<'e> {
    pub const EMPTY: RawLent<'static> = RawLent {
        ptr: NonNull::<u8>::dangling().as_ptr().cast_const(),
        len: 0,
        _e: PhantomData,
    };
    #[cfg(feature = "host")]
    pub(crate) fn lent(ptr: *const u8, len: usize, _ctx: Ctx<'e>) -> RawLent<'e> {
        RawLent {
            ptr,
            len,
            _e: PhantomData,
        }
    }
    pub fn get(self) -> &'e [u8] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: `Arena::lend` appends into a fixed-cap arena, and `'e` is scoped to one `Host::scoped` call;
        // the host resets that arena through `host::once_unscoped`, so only after every such call has ended.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }
    pub fn len(self) -> usize {
        self.len
    }
    pub fn is_empty(self) -> bool {
        self.len == 0
    }
}

impl<'e> CryptoRet<'e> {
    pub fn empty(_ctx: Ctx<'e>, status: u32) -> CryptoRet<'e> {
        CryptoRet {
            status,
            _r: 0,
            out: RawLent::EMPTY,
        }
    }
}

const HOST_ENTRIES: u32 = 9;

/// Context word of a table whose HOLD retains the lent memory until RELEASE, as `Host::retaining` promises.
/// Plugins built apart from the host read it, so it never changes; it is odd, so no aligned context pointer equals it.
const RETAINING_CTX: usize = 0x484f_4c45;

impl Host {
    pub const fn size(&self) -> u32 {
        self.size
    }
    pub const fn count(&self) -> u32 {
        self.count
    }
    /// Builds a table that is not trusted to retain memory: [`HeldBytes::hold`] refuses it and callers copy.
    ///
    /// # Panics
    /// If `ctx` is the word reserved for retaining tables.
    pub const fn new(ctx: usize, fns: HostFns) -> Host {
        assert!(
            ctx != RETAINING_CTX,
            "busbar-ffi: this context word is reserved for retaining hosts"
        );
        Host::with_ctx(ctx, fns)
    }
    /// Builds a table [`HeldBytes::hold`] trusts to retain memory.
    ///
    /// # Retention contract
    /// `fns.service` answers `SERVICE_HOLD` with OK and an eight-byte handle only after it holds an owner that keeps
    /// the whole lent span allocated and immutable until `SERVICE_RELEASE` of that handle. Crate-private because safe
    /// code cannot be held to it: `host::lend::table` is the one caller and serves both ids itself.
    #[cfg(feature = "host")]
    pub(crate) const fn retaining(fns: HostFns) -> Host {
        Host::with_ctx(RETAINING_CTX, fns)
    }
    const fn with_ctx(ctx: usize, fns: HostFns) -> Host {
        Host {
            size: size_of::<Host>() as u32,
            count: HOST_ENTRIES,
            ctx,
            fns,
        }
    }
    pub const fn fns(&self) -> &HostFns {
        &self.fns
    }
    /// Runs `f` with a freshly branded `Ctx<'e>` so lent host outputs cannot escape the call.
    pub fn scoped<R>(&self, f: impl for<'e> FnOnce(Ctx<'e>) -> R) -> R {
        #[cfg(feature = "host")]
        let _live = crate::host::LiveScope::enter();
        f(Ctx {
            word: self.ctx,
            _e: PhantomData,
        })
    }
}

/// Unique, non-reusable identity tagging chain-scoped byte handles.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChainId {
    inst: u64,
    thread: u32,
    serial: u64,
}

static NEXT_THREAD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
std::thread_local! {
    static THREAD: Cell<u32> = const { Cell::new(0) };
    static SERIAL: Cell<u64> = const { Cell::new(0) };
    // The chain being polled and its step: 0 at the first poll, one more at each resume.
    static CURRENT: Cell<Option<(ChainId, u64)>> = const { Cell::new(None) };
}

/// Claims the next thread number, or None for good once they run out: a wrapped number would repeat a live id.
fn next_thread(counter: &core::sync::atomic::AtomicU32) -> Option<u32> {
    let order = core::sync::atomic::Ordering::Relaxed;
    counter
        .fetch_update(order, order, |next| next.checked_add(1))
        .ok()
}

impl ChainId {
    pub(crate) fn mint(inst: u64) -> Option<ChainId> {
        let mut thread = THREAD.get();
        if thread == 0 {
            thread = next_thread(&NEXT_THREAD)?;
            THREAD.set(thread);
        }
        let serial = SERIAL.get().wrapping_add(1);
        SERIAL.set(serial);
        Some(ChainId {
            inst,
            thread,
            serial,
        })
    }
}

/// RAII guard setting `CURRENT` for a chain poll and restoring it on exit or unwind.
pub(crate) struct CurrentGuard {
    prev: Option<(ChainId, u64)>,
}
impl CurrentGuard {
    pub(crate) fn enter(id: ChainId, step: u64) -> CurrentGuard {
        CurrentGuard {
            prev: CURRENT.replace(Some((id, step))),
        }
    }
}
impl Drop for CurrentGuard {
    fn drop(&mut self) {
        // Negative-control cfg used by ABI tests to verify stale-handle detection.
        #[cfg(not(busbar_abi_test_bare_current))]
        CURRENT.set(self.prev);
        #[cfg(busbar_abi_test_bare_current)]
        let _ = &self.prev;
    }
}

/// Chain-scoped byte handle (`Send`, `!Sync`); readable only while its owning chain is being polled. The chain's start
/// arguments read at every step; the results of one resume read in that step and the next, as long as the host
/// keeps them.
pub struct ChainBytes {
    ptr: Shared<u8>,
    len: usize,
    id: ChainId,
    /// The step whose resume lent the bytes, or 0 for the chain's start arguments.
    step: u64,
    _ns: PhantomData<Cell<()>>,
}

impl ChainBytes {
    pub(crate) fn of(bytes: Bytes<'_>, id: &ChainId) -> ChainBytes {
        ChainBytes::of_step(bytes, id, 0)
    }
    /// The results lent by the resume that began `step` (1 or later).
    pub(crate) fn of_step(bytes: Bytes<'_>, id: &ChainId, step: u64) -> ChainBytes {
        ChainBytes {
            ptr: bytes.ptr,
            len: bytes.len,
            id: *id,
            step,
            _ns: PhantomData,
        }
    }
    /// Whether this chain is being polled on this thread, at a step the host still keeps the bytes for.
    fn readable(&self) -> bool {
        CURRENT.get().is_some_and(|(id, now)| {
            id == self.id && (self.step == 0 || now.saturating_sub(self.step) <= 1)
        })
    }
    /// Accesses the bytes if this chain is currently being polled on this thread and the host still keeps them; panics
    /// otherwise.
    pub fn with<R>(&self, f: impl for<'a> FnOnce(&'a [u8]) -> R) -> R {
        if !self.readable() {
            panic!("busbar-ffi: a ChainBytes read outside its own chain or step (StaleHandle)");
        }
        if self.len == 0 {
            return f(&[]);
        }
        // SAFETY: the host keeps start arguments immutably until token retirement and one resume's results until the
        // next resume returns; `readable` proves this chain is active on this thread within that time.
        f(unsafe { core::slice::from_raw_parts(self.ptr.get(), self.len) })
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn to_vec(&self) -> Vec<u8> {
        self.with(<[u8]>::to_vec)
    }
}

/// Plane host service ID for retaining a lent call blob past the call (`HOLD`).
pub const SERVICE_HOLD: u64 = ((KindCode::Plane as u64) << 32) | 1;
/// Plane host service ID for releasing a held call blob (`RELEASE`).
pub const SERVICE_RELEASE: u64 = ((KindCode::Plane as u64) << 32) | 2;

/// Zero-copy handle to host-retained immutable memory, released back to the host on drop.
pub struct HeldBytes {
    ptr: Shared<u8>,
    len: usize,
    handle: u64,
    host: &'static Host,
}

impl HeldBytes {
    /// Requests the host to retain `blob` past the current call; returns `None` if unsupported or refused.
    ///
    /// The handle outlives the borrow of `blob`, so only a table under `Host::retaining`'s contract is asked.
    pub fn hold(host: &'static Host, blob: Bytes<'_>) -> Option<HeldBytes> {
        if blob.len == 0 || host.ctx != RETAINING_CTX {
            return None;
        }
        let service = host.fns.service?;
        let blobs = [blob];
        let call = crate::vt::Call::new(0, &[], &[], &blobs);
        let mut answer = [0u8; RawOut::MIN];
        let mut out = RawOut::over(&mut answer);
        let status = host.scoped(|ctx| service(ctx, SERVICE_HOLD, &call, &mut out));
        if status != Status::OK || out.len() != 8 {
            return None;
        }
        let word: [u8; 8] = answer.get(..8)?.try_into().ok()?;
        Some(HeldBytes {
            ptr: blob.ptr,
            len: blob.len,
            handle: u64::from_le_bytes(word),
            host,
        })
    }
    pub fn get(&self) -> &[u8] {
        Bytes {
            ptr: self.ptr,
            len: self.len,
            _l: PhantomData,
        }
        .get()
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl AsRef<[u8]> for HeldBytes {
    fn as_ref(&self) -> &[u8] {
        self.get()
    }
}

impl core::fmt::Debug for HeldBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeldBytes")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Drop for HeldBytes {
    fn drop(&mut self) {
        let Some(service) = self.host.fns.service else {
            return;
        };
        let head = self.handle.to_le_bytes();
        let blobs = [Bytes {
            ptr: self.ptr,
            len: self.len,
            _l: PhantomData,
        }];
        let call = crate::vt::Call::new(0, &head, &[], &blobs);
        let mut answer = [0u8; RawOut::MIN];
        let mut out = RawOut::over(&mut answer);
        let _ = self
            .host
            .scoped(|ctx| service(ctx, SERVICE_RELEASE, &call, &mut out));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_view_reads_empty_whatever_its_pointer() {
        let bytes = [
            Bytes {
                ptr: Shared::new(core::ptr::null()),
                len: 0,
                _l: PhantomData,
            },
            Bytes::EMPTY,
            Bytes {
                ptr: Shared::new(core::ptr::without_provenance(1)),
                len: 0,
                _l: PhantomData,
            },
        ];
        for b in bytes {
            assert!(b.is_empty());
            assert_eq!(b.get(), &[] as &[u8]);
            assert_eq!(Str(b).get(), "");
        }
        let slices: [Slice<'static, u64>; 2] = [
            Slice {
                ptr: Shared::new(core::ptr::null()),
                len: 0,
                _l: PhantomData,
            },
            Slice {
                ptr: Shared::new(core::ptr::without_provenance(3)),
                len: 0,
                _l: PhantomData,
            },
        ];
        for s in slices {
            assert!(s.get().is_empty());
        }
        assert!(RawLent::EMPTY.get().is_empty());
    }

    #[test]
    fn the_views_are_send_and_sync() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<Bytes<'static>>();
        send_sync::<Str<'static>>();
        send_sync::<Slice<'static, u64>>();
        send_sync::<Slice<'static, Pair<'static>>>();
        send_sync::<Pair<'static>>();
        send_sync::<&[Pair<'static>]>();
        send_sync::<crate::Plugin>();
        fn send<T: Send>() {}
        send::<ChainBytes>();
    }

    #[test]
    fn a_view_reads_back_what_it_borrows() {
        assert_eq!(Bytes::new(b"abc").get(), b"abc");
        assert_eq!(Str::new("h\u{e9}").get(), "h\u{e9}");
        assert_eq!(Slice::new(&[1u64, 2, 3][..]).get(), &[1, 2, 3]);
        let pairs = [Pair {
            name: Str::new("accept"),
            value: Bytes::new(b"*/*"),
        }];
        let read = Slice::new(&pairs[..]).get();
        assert_eq!(read[0].name.get(), "accept");
        assert_eq!(read[0].value.get(), b"*/*");
        assert!(!Bytes::new(&[]).ptr.get().is_null());
    }

    extern "C" fn grow_to_64(_ctx: Ctx<'_>, raw: &mut RawOut, need: usize) -> bool {
        // The test host keeps its own record of what was written: mirror it before the block moves.
        GROWN.with(|g| {
            let mut next = vec![0u8; 64];
            if raw.len + need > next.len() {
                return false;
            }
            let old = raw.len;
            if let Some(src) = g.borrow().get(..old) {
                next[..old].copy_from_slice(src);
            }
            raw.repoint_for_tests(&mut next);
            *g.borrow_mut() = next;
            true
        })
    }
    std::thread_local! {
        static GROWN: core::cell::RefCell<Vec<u8>> = const { core::cell::RefCell::new(Vec::new()) };
    }
    impl RawOut {
        fn repoint_for_tests(&mut self, buf: &mut [u8]) {
            self.ptr = buf.as_mut_ptr();
            self.cap = buf.len();
        }
    }
    static TEST_HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: Some(grow_to_64),
            deployment: None,
            service: None,
        },
    );

    #[test]
    fn out_writes_in_place_and_follows_a_grow() {
        let mut first = vec![0u8; 4];
        GROWN.with(|g| *g.borrow_mut() = first.clone());
        let mut raw = RawOut {
            ptr: first.as_mut_ptr(),
            len: 0,
            cap: first.len(),
        };
        let mut out = Out::new(&mut raw, &TEST_HOST);
        assert!(out.append(b"abc"));
        // The test grow copies from its own record of the buffer, so mirror the bytes there.
        GROWN.with(|g| g.borrow_mut()[..3].copy_from_slice(b"abc"));
        assert!(out.append(b"defgh"), "grows past 4");
        assert!(out.patch(0, b"A"));
        assert!(!out.patch(7, b"zz"), "past what was written");
        out.truncate(2);
        assert_eq!(out.written(), 2);
        assert!(!out.append(&[0u8; 100]), "over the host's cap: Full");
        GROWN.with(|g| {
            let g = g.borrow();
            assert_eq!(&g[..2], b"Ab");
            assert!(g[2..8].iter().all(|b| *b == 0), "the cut is zeroed");
        });
        drop(first);
    }

    #[test]
    fn out_append_secret_and_drop_prefix_preserve_bytes() {
        let mut block = [0xa5u8; 32];
        let mut raw = RawOut::over(&mut block);
        let mut out = Out::new(&mut raw, &TEST_HOST);
        reset_secret_copied_bytes();
        assert!(out.append(b"pref"));
        assert_eq!(secret_copied_bytes(), 0);
        assert!(out.append_secret(b"secret-token"));
        assert_eq!(secret_copied_bytes(), 12);
        assert_eq!(out.written(), 16);
        assert_eq!(out.written_bytes(), b"prefsecret-token");
        out.drop_reserved_prefix(4);
        assert_eq!(secret_copied_bytes(), 24);
        assert_eq!(out.written(), 12);
        assert_eq!(out.written_bytes(), b"secret-token");
        assert!(block[12..16].iter().all(|&b| b == 0));
    }

    #[test]
    fn fix1_an_answer_cut_back_no_longer_closes_the_session_it_marked() {
        let mut block = [0u8; 32];
        let mut raw = RawOut::over(&mut block);
        let mut closed = false;
        let mut out = Out::with_close(&mut raw, &TEST_HOST, &mut closed);
        assert!(out.append(b"finish closed"));
        out.mark_session_closed();
        assert!(out.is_session_closed());
        out.truncate(0);
        assert!(!out.is_session_closed(), "the mark outlived its answer");
    }

    #[test]
    fn thread_numbers_run_out_instead_of_wrapping() {
        let counter = core::sync::atomic::AtomicU32::new(u32::MAX - 1);
        assert_eq!(next_thread(&counter), Some(u32::MAX - 1));
        for _ in 0..3 {
            assert_eq!(next_thread(&counter), None);
        }
        assert_eq!(counter.into_inner(), u32::MAX, "never back to a used one");
    }

    #[test]
    fn chain_bytes_refuse_a_read_outside_their_chain() {
        let data = b"chain".to_vec();
        let Some(id) = ChainId::mint(7) else {
            panic!("mint");
        };
        let handle = ChainBytes::of(Bytes::new(&data), &id);
        {
            let _current = CurrentGuard::enter(id, 0);
            assert_eq!(handle.to_vec(), b"chain");
        }
        let stale = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| handle.to_vec()));
        assert!(stale.is_err(), "no chain is being polled");
        let Some(other) = ChainId::mint(7) else {
            panic!("mint");
        };
        assert_ne!(other, id, "ids are never reused");
    }

    #[cfg(feature = "host")]
    mod held {
        use super::*;

        /// Answers every service with OK and a handle, and keeps no reference to the lent memory.
        extern "C" fn acknowledge_only(
            _ctx: Ctx<'_>,
            _id: u64,
            _call: &crate::vt::Call<'_>,
            out: &mut RawOut,
        ) -> Status {
            if crate::host::answer(out, &1u64.to_le_bytes()) {
                Status::OK
            } else {
                Status::FAULT
            }
        }

        static ACKNOWLEDGES_ONLY: Host = Host::new(
            0,
            HostFns {
                now: None,
                mono: None,
                random: None,
                crypto: None,
                log: None,
                log_level: None,
                grow: None,
                deployment: None,
                service: Some(acknowledge_only),
            },
        );

        #[test]
        fn a_safe_host_table_never_gets_a_zero_copy_hold() {
            let body = b"lent for one call".to_vec();
            let held = HeldBytes::hold(&ACKNOWLEDGES_ONLY, Bytes::new(&body));
            assert!(
                held.is_none(),
                "an OK from a table that never promised retention must not outlive the lent borrow"
            );
            drop(held);
            drop(body);
        }
    }
}
