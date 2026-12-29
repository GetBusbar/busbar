// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared byte custody: live bytes grow by copy-and-wipe, consumed bytes are wiped, and
//! dropping the owner wipes the live extent. Mutable borrows are slices and cannot grow. Every copy
//! into or within custody (append, growth, compaction, `into_vec`, `Clone`, `From<&[u8]>`) goes
//! through general-purpose registers, a word or a byte at a time ([`copy_bytes`]), never `memcpy`, so
//! no secret is left in a vector register.
//! `busbar-contract` re-exports its types; a plugin names `busbar_plugin_sdk::secure` itself.
#![forbid(unsafe_code)]

mod string;
pub use string::SecureString;

use std::fmt;
use std::io;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// The smallest allocation a growing [`SecureVec`] makes.
const MIN_CAP: usize = 1024;

/// A byte queue that wipes what it releases.
///
/// Live bytes are `v[head..end]`. `v[..head]` and `v[end..v.len()]` are zero. `v.len()` is the
/// zero-initialised extent (allocated and zeroed once, at growth or adoption). Drop wipes
/// the live bytes before the free; the rest is zero already.
pub struct SecureVec {
    v: Vec<u8>,
    head: usize,
    end: usize,
}

/// An uncommitted read owns its whole loan, including bytes outside the live extent.
/// Abandoning it wipes the whole loan (the buffer may itself drop during unwind).
struct ReadLoan<'a> {
    bytes: &'a mut [u8],
    committed: bool,
}

impl Drop for ReadLoan<'_> {
    fn drop(&mut self) {
        if !self.committed {
            wipe(self.bytes);
        }
    }
}

/// A [`SecureVec`] could not get the memory it needed; nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

impl fmt::Display for Overflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("buffer allocation failed")
    }
}

impl Default for SecureVec {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureVec {
    /// An empty buffer; allocates nothing.
    #[must_use]
    pub fn new() -> Self {
        Self {
            v: Vec::new(),
            head: 0,
            end: 0,
        }
    }

    /// An empty buffer with `cap` zeroed bytes of room, allocated once: while what it is given
    /// fits, it never grows. The exact-size form for an encoder that knows its output size.
    ///
    /// # Errors
    /// [`Overflow`] when the memory cannot be allocated.
    pub fn with_capacity(cap: usize) -> Result<Self, Overflow> {
        let mut v: Vec<u8> = Vec::new();
        v.try_reserve_exact(cap).map_err(|_| Overflow)?;
        v.resize(cap, 0);
        Ok(Self { v, head: 0, end: 0 })
    }

    /// An empty buffer with `cap` zeroed bytes of room, as [`SecureVec::with_capacity`], over the memory of
    /// `block`: one a buffer gave up through [`SecureVec::into_vec`] once it held nothing.
    #[cfg(feature = "memio")]
    pub(crate) fn over(mut block: Vec<u8>, cap: usize) -> Self {
        block.clear();
        block.resize(cap, 0);
        Self {
            v: block,
            head: 0,
            end: 0,
        }
    }

    /// Append one byte.
    ///
    /// # Errors
    /// [`Overflow`] when the memory for it cannot be allocated.
    pub fn push(&mut self, b: u8) -> Result<(), Overflow> {
        self.extend(&[b])
    }

    /// `n` zero bytes, all live: the buffer a reader fills in place and then [`truncate`]s to what
    /// it wrote.
    ///
    /// [`truncate`]: SecureVec::truncate
    #[must_use]
    pub fn zeroed(n: usize) -> Self {
        Self {
            v: vec![0; n],
            head: 0,
            end: n,
        }
    }

    /// Append `b`, aborting on allocation failure as `Vec` does: the infallible form of
    /// [`SecureVec::extend`] for buffers off the carrier path.
    ///
    /// # Panics
    /// When the memory for `b` cannot be allocated.
    pub fn extend_from_slice(&mut self, b: &[u8]) {
        self.extend(b).expect("secure buffer allocation");
    }

    /// Keep the first `n` live bytes; the cut tail is wiped.
    pub fn truncate(&mut self, n: usize) {
        if n < self.len() {
            let cut = self.head + n;
            wipe(&mut self.v[cut..self.end]);
            self.end = cut;
            if self.head == self.end {
                self.head = 0;
                self.end = 0;
            }
        }
    }

    /// The live bytes as a plain `Vec`, without a copy when nothing was consumed (the zeroed room
    /// past them stays as spare capacity, all zero). ONLY to hand the bytes to another owner that
    /// wipes them (`Secret`, `Held`): the `Vec` itself wipes nothing.
    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        if self.head != 0 {
            let live = self.len();
            shift_front(&mut self.v, self.head, self.end);
            wipe(&mut self.v[live..self.end]);
            self.head = 0;
            self.end = live;
        }
        let mut v = std::mem::take(&mut self.v);
        v.truncate(self.end);
        self.head = 0;
        self.end = 0;
        v
    }

    /// The live bytes held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.end - self.head
    }

    /// Whether no live byte is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.end == self.head
    }

    /// The zero-initialised extent of the allocation.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.v.len()
    }

    /// THE read surface: the live bytes `[head, end)`, never the consumed prefix.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.v[self.head..self.end]
    }

    /// Wipe-and-advance: the first `n` live bytes are wiped and released; nothing moves. Once
    /// empty, both offsets reset for free.
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.len());
        wipe(&mut self.v[self.head..self.head + n]);
        self.head += n;
        if self.head == self.end {
            self.head = 0;
            self.end = 0;
        }
    }

    /// Append `b`. On [`Overflow`] nothing is appended and the held bytes are unchanged.
    ///
    /// # Errors
    /// [`Overflow`] when the memory for `b` cannot be allocated.
    pub fn extend(&mut self, b: &[u8]) -> Result<(), Overflow> {
        self.room(b.len())?;
        copy_bytes(&mut self.v[self.end..self.end + b.len()], b);
        self.end += b.len();
        Ok(())
    }

    /// Only when empty (everything is zero): truncate the zero extent to `keep` and give the memory
    /// back. No wipe is needed.
    pub fn shrink_when_empty(&mut self, keep: usize) {
        if self.is_empty() && self.v.len() > keep {
            self.v.truncate(keep);
            self.v.shrink_to(keep);
        }
    }

    /// Wipe and release every live byte.
    pub fn clear(&mut self) {
        let n = self.len();
        self.consume(n);
    }

    /// Wipe and release every live byte, then release excess capacity above `max_cap`.
    pub fn reset_bounded(&mut self, max_cap: usize) {
        self.clear();
        self.shrink_when_empty(max_cap);
    }

    /// Lend `[end, end + max)` (already zero) to `read` and keep the `k` bytes it reports. With
    /// [`Tail::Wipe`], whatever `read` wrote past `k` is wiped. A reader reporting `k > max` broke
    /// its contract: nothing is kept, the lent region is wiped and the answer is `InvalidData`.
    /// An error or unwind wipes the entire lent region under either tail mode, preserving the
    /// prior live bytes. The reader's panic propagates after cleanup.
    ///
    /// # Errors
    /// [`Overflow`] when the lent region cannot be allocated.
    pub fn read_into(
        &mut self,
        max: usize,
        tail: Tail,
        read: impl FnOnce(&mut [u8]) -> io::Result<usize>,
    ) -> Result<io::Result<usize>, Overflow> {
        self.room(max)?;
        let lent = self.end..self.end + max;
        let mut loan = ReadLoan {
            bytes: &mut self.v[lent],
            committed: false,
        };
        match read(loan.bytes) {
            Ok(k) if k <= max => {
                if tail == Tail::Wipe {
                    wipe(&mut loan.bytes[k..]);
                }
                // `room` already checked end + max; no user code or fallible step separates
                // advancing the live extent from committing the loan.
                self.end += k;
                loan.committed = true;
                Ok(Ok(k))
            }
            Ok(_) => Ok(Err(io::ErrorKind::InvalidData.into())),
            Err(error) => Ok(Err(error)),
        }
    }

    /// Ensures room for `add` bytes after `end` (inline fast path; cold move/growth in [`Self::grow`]).
    fn room(&mut self, add: usize) -> Result<(), Overflow> {
        if self.end.checked_add(add).ok_or(Overflow)? <= self.v.len() {
            return Ok(());
        }
        self.grow(add)
    }

    #[inline(never)]
    fn grow(&mut self, add: usize) -> Result<(), Overflow> {
        let live = self.len();
        let need = live.checked_add(add).ok_or(Overflow)?;
        if self.head >= live && need <= self.v.len() {
            // At least half the used span is consumed: move the `live` (≤ `head`) bytes to 0.
            shift_front(&mut self.v, self.head, self.end);
            moved(live);
            wipe(&mut self.v[live..self.end]);
            self.head = 0;
            self.end = live;
            return Ok(());
        }
        // A block lent with more room than its zeroed extent (`over`): the room is taken where it is.
        if self.end + add <= self.v.capacity() {
            self.v.resize(self.end + add, 0);
            return Ok(());
        }
        if growth_refused() {
            return Err(Overflow);
        }
        let cap = need.max(self.v.len().saturating_mul(2)).max(MIN_CAP);
        let mut n: Vec<u8> = Vec::new();
        n.try_reserve_exact(cap).map_err(|_| Overflow)?;
        n.resize(cap, 0); // the one zero-fill, at growth only
        copy_bytes(&mut n[..live], &self.v[self.head..self.end]);
        moved(live);
        // The old block's live span (the rest is zero) is wiped, then freed.
        let mut old = std::mem::replace(&mut self.v, n);
        wipe(&mut old[self.head..self.end]);
        wiped_growth();
        self.head = 0;
        self.end = live;
        Ok(())
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SecureVec {
    /// The whole zero-initialised extent, consumed prefix and tail included (tests only).
    #[must_use]
    pub fn allocation(&self) -> &[u8] {
        &self.v
    }

    /// The live range within `allocation` (test observation only).
    #[must_use]
    pub fn live_range(&self) -> std::ops::Range<usize> {
        self.head..self.end
    }
}

/// Encoders (`serde_json::to_writer`, `write!`) append through [`SecureVec::extend`].
impl io::Write for SecureVec {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.extend(buf)
            .map(|()| buf.len())
            .map_err(|_| io::ErrorKind::OutOfMemory.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl fmt::Debug for SecureVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureVec")
            .field("len", &self.len())
            .finish()
    }
}

impl Zeroize for SecureVec {
    /// Wipe the live bytes (everything outside them is already zero) and hold nothing; the
    /// allocation is kept, all zero.
    fn zeroize(&mut self) {
        wipe(&mut self.v[self.head..self.end]);
        self.head = 0;
        self.end = 0;
    }
}

impl Drop for SecureVec {
    // Out-of-line drop avoids duplicating wipe glue at every holder's drop site.
    #[inline(never)]
    fn drop(&mut self) {
        wipe(&mut self.v[self.head..self.end]);
        wiped_drop();
    }
}

/// The live bytes only, exact size, in a new [`SecureVec`]: no copy leaves custody.
impl Clone for SecureVec {
    fn clone(&self) -> Self {
        Self::from(self.as_slice())
    }
}

impl ZeroizeOnDrop for SecureVec {}

/// Adopt `v` without a copy: its bytes are the live bytes. The spare capacity is zero-filled once
/// (no reallocation), so bytes a caller truncated away are scrubbed and the "outside live is zero"
/// rule holds.
impl From<Vec<u8>> for SecureVec {
    fn from(mut v: Vec<u8>) -> Self {
        let end = v.len();
        v.resize(v.capacity(), 0);
        Self { v, head: 0, end }
    }
}

/// The bytes as an array, copied straight out of custody; the wrong length hands the value back unread.
impl<const N: usize> TryFrom<SecureVec> for [u8; N] {
    type Error = SecureVec;
    fn try_from(v: SecureVec) -> Result<Self, SecureVec> {
        if v.as_slice().len() != N {
            return Err(v);
        }
        let mut out = [0; N];
        copy_bytes(&mut out, v.as_slice());
        Ok(out)
    }
}

/// One exact copy of `b`.
impl From<&[u8]> for SecureVec {
    fn from(b: &[u8]) -> Self {
        let mut v = vec![0; b.len()];
        copy_bytes(&mut v, b);
        Self::from(v)
    }
}

/// The live bytes; a slice cannot grow, so nothing reallocates through it.
impl std::ops::Deref for SecureVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::ops::DerefMut for SecureVec {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.v[self.head..self.end]
    }
}

impl AsRef<[u8]> for SecureVec {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// Controls whether [`SecureVec::read_into`] wipes `[k, max)` after a successful read.
///
/// Errors, excessive counts, and unwinds always wipe the entire lent region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tail {
    /// Reader writes strictly within `..k` (e.g. rustls plaintext reader).
    Trusted,
    /// Wipe `[k, max)` after a successful read.
    Wipe,
}

/// Zeroes `s` with a fast `memset` followed by a compiler barrier so dead-store elimination cannot elide the wipe.
pub fn wipe_bytes(s: &mut [u8]) {
    s.fill(0);
    zeroize::optimization_barrier(&*s);
}

/// Zeroes `s` as [`wipe_bytes`] does.
pub(crate) fn wipe(s: &mut [u8]) {
    wipe_bytes(s);
}

macro_rules! sec_one { ($($i:item)*) => { $($i)* }; }
sec_one! {
    /// Scalar GP-register word copy (`#[inline(never)]` + per-word `compiler_fence(SeqCst)`)
    /// preventing `memcpy`/SIMD auto-vectorization and stack-spilling barriers (Q24).
    #[inline(never)] pub fn copy_bytes(into: &mut [u8], from: &[u8]) { use core::sync::atomic::{Ordering::SeqCst, compiler_fence}; #[inline(always)] fn copy_w(d: &mut [u8; 8], s: &[u8; 8]) { let w = u64::from_ne_bytes(*s); compiler_fence(SeqCst); *d = w.to_ne_bytes(); compiler_fence(SeqCst); } let n = into.len().min(from.len()); copied(n); if n >= 8 { let (dc32, dr32) = into[..n].as_chunks_mut::<32>(); let (sc32, sr32) = from[..n].as_chunks::<32>(); for (d, s) in dc32.iter_mut().zip(sc32) { if let ([d0, d1, d2, d3], [s0, s1, s2, s3]) = (d.as_chunks_mut::<8>().0, s.as_chunks::<8>().0) { copy_w(d0, s0); copy_w(d1, s1); copy_w(d2, s2); copy_w(d3, s3); } } let (dc8, dr8) = dr32.as_chunks_mut::<8>(); let (sc8, _) = sr32.as_chunks::<8>(); for (d, s) in dc8.iter_mut().zip(sc8) { copy_w(d, s); } if !dr8.is_empty() && let (Ok(d), Ok(s)) = (<&mut [u8; 8]>::try_from(&mut into[n - 8..n]), <&[u8; 8]>::try_from(&from[n - 8..n])) { copy_w(d, s); } return; } for (to, &byte) in into[..n].iter_mut().zip(&from[..n]) { compiler_fence(SeqCst); *to = byte; compiler_fence(SeqCst); } }
    /// Move `v[head..end]` to `v[..end - head]` using scalar GP-register word copies when
    /// `head >= 8 && len >= 8` (loading the overlapping final word first) and byte-wise otherwise.
    #[inline(never)] pub fn shift_front(v: &mut [u8], head: usize, end: usize) { use core::sync::atomic::{Ordering::SeqCst, compiler_fence}; let end = end.min(v.len()); let len = end.saturating_sub(head); copied(len); if head == 0 || len == 0 { return; }; if head >= 8 && len >= 8 { let tail = if !len.is_multiple_of(8) { <&[u8; 8]>::try_from(&v[end - 8..end]).ok().map(|s| { let w = u64::from_ne_bytes(*s); compiler_fence(SeqCst); w }) } else { None }; let mut at = head; while at + 32 <= end { for step in 0..4 { let (sa, da) = (at + step * 8, at + step * 8 - head); if let Ok(s) = <&[u8; 8]>::try_from(&v[sa..sa + 8]) { let w = u64::from_ne_bytes(*s); compiler_fence(SeqCst); if let Ok(d) = <&mut [u8; 8]>::try_from(&mut v[da..da + 8]) { *d = w.to_ne_bytes(); compiler_fence(SeqCst); } } } at += 32; } while at + 8 <= end { let da = at - head; if let Ok(s) = <&[u8; 8]>::try_from(&v[at..at + 8]) { let w = u64::from_ne_bytes(*s); compiler_fence(SeqCst); if let Ok(d) = <&mut [u8; 8]>::try_from(&mut v[da..da + 8]) { *d = w.to_ne_bytes(); compiler_fence(SeqCst); } } at += 8; } if let Some(w) = tail && let Ok(d) = <&mut [u8; 8]>::try_from(&mut v[len - 8..len]) { *d = w.to_ne_bytes(); compiler_fence(SeqCst); } return; } for at in head..end { let b = v[at]; compiler_fence(SeqCst); v[at - head] = b; compiler_fence(SeqCst); } }
    #[cfg(any(test, feature = "test-support"))] thread_local! { static COPIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    #[cfg(any(test, feature = "test-support"))] fn copied(n: usize) { COPIED.with(|c| c.set(c.get().saturating_add(n))); }
    #[cfg(not(any(test, feature = "test-support")))] const fn copied(_: usize) {}
    /// Bytes moved via [`copy_bytes`] or [`shift_front`] on this thread (test observation only).
    #[cfg(any(test, feature = "test-support"))] #[must_use] pub fn copied_bytes() -> usize { COPIED.with(std::cell::Cell::get) }
    #[cfg(any(test, feature = "test-support"))] pub fn reset_copied_bytes() { COPIED.with(|c| c.set(0)); }
    #[cfg(any(test, feature = "test-support"))] thread_local! { static REFUSE_GROWTH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; static MOVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    #[cfg(any(test, feature = "test-support"))] fn moved(n: usize) { MOVED.with(|m| m.set(m.get() + n)); }
    #[cfg(not(any(test, feature = "test-support")))] const fn moved(_: usize) {}
}

/// Test hook: while `refuse` is set on this thread, every [`SecureVec`] growth fails with
/// [`Overflow`], as an allocator failure would.
#[cfg(any(test, feature = "test-support"))]
pub fn refuse_growth(refuse: bool) {
    REFUSE_GROWTH.with(|r| r.set(refuse));
}

#[cfg(any(test, feature = "test-support"))]
fn growth_refused() -> bool {
    REFUSE_GROWTH.with(std::cell::Cell::get)
}

#[cfg(not(any(test, feature = "test-support")))]
const fn growth_refused() -> bool {
    false
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static WIPE_COUNTS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

/// Bytes moved by the shared queue on this thread (test observation only).
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn moved_bytes() -> usize {
    MOVED.with(std::cell::Cell::get)
}

/// Completed growth and drop wipes on this thread (test observation only).
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn wipe_counts() -> (usize, usize) {
    WIPE_COUNTS.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "test-support"))]
fn wiped_growth() {
    WIPE_COUNTS.with(|counts| {
        let (growth, drop) = counts.get();
        counts.set((growth + 1, drop));
    });
}
#[cfg(not(any(test, feature = "test-support")))]
const fn wiped_growth() {}

#[cfg(any(test, feature = "test-support"))]
fn wiped_drop() {
    WIPE_COUNTS.with(|counts| {
        let (growth, drop) = counts.get();
        counts.set((growth, drop + 1));
    });
}
#[cfg(not(any(test, feature = "test-support")))]
const fn wiped_drop() {}
