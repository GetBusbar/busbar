// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Feature `zero-alloc`: the zeroizing global allocator a busbar binary installs over its backing allocator
//! (jemalloc on Unix, `System` on Windows MSVC):
//!
//! ```ignore
//! #[global_allocator]
//! static GLOBAL: busbar_ffi::Zeroizing<tikv_jemallocator::Jemalloc> =
//!     busbar_ffi::Zeroizing::new(tikv_jemallocator::Jemalloc);
//! ```
//!
//! Every block is overwritten with zeros before the backing allocator gets it back, so a freed buffer (a body, a
//! header value, a credential, the bytes hyper and h2 read off the wire) no longer sits in the free heap, in a core
//! dump or in a later allocation's spare capacity. One process-wide wipe replaces the per-crate `zeroize` features
//! the http, h2 and hyper forks carried (upstream's direction when it closed hyperium/http#901 and #902,
//! hyperium/h2#1033 and #1034, hyperium/hyper#4306 and #4307).
//!
//! Soundness, kept here:
//! - `alloc` and `alloc_zeroed` forward to the backing allocator unchanged;
//! - `dealloc` writes zero over the whole block (`layout.size()` bytes, the caller's until the backing `dealloc`)
//!   and then forwards. The stores are volatile: a store into a block about to be freed is dead to the compiler,
//!   which may otherwise drop it (LLVM does before `free`);
//! - `realloc` never resizes in place: the backing allocator could move the block and free the old one unwiped,
//!   or keep a shrunk block's tail unwiped. It takes a new block from the backing allocator, copies the kept
//!   prefix, then wipes and frees the old block (the allocate, copy, free sequence `GlobalAlloc::realloc`
//!   documents). When the new block cannot be had it returns null and leaves the old block untouched;
//! - nothing here allocates, panics or reads a block's bytes.
//!
//! Not covered: bytes that never pass through the Rust global allocator (stack copies, registers, kernel buffers,
//! memory a C library maps itself), blocks still live at exit or abort, and a plugin image loaded by `dlopen`,
//! which has its own global allocator unless it installs this one.
//!
//! `unsafe` here: `GlobalAlloc` for `Zeroizing` and its four fns, their four forwarding calls, realloc's copy and
//! old-block free, `wipe` and its two volatile stores; the tests' `Peek` allocator and their direct calls.

use core::alloc::{GlobalAlloc, Layout};
use core::sync::atomic::{Ordering, compiler_fence};

const WORD: usize = size_of::<usize>();

/// A global allocator over `A` that overwrites every block with zeros before `A` gets it back (module doc).
#[derive(Clone, Copy, Debug, Default)]
pub struct Zeroizing<A>(A);

impl<A> Zeroizing<A> {
    /// `backing`, wrapped; `const`, for a `#[global_allocator]` static.
    pub const fn new(backing: A) -> Self {
        Self(backing)
    }
}

/// Writes zero over the `len` bytes at `ptr` with volatile stores, a word at a time over the aligned middle.
///
/// # Safety
///
/// `ptr..ptr + len` lies in one live block the caller may write.
unsafe fn wipe(ptr: *mut u8, len: usize) {
    // `align_offset` may answer usize::MAX ("cannot align"): then every byte is written singly.
    let head = ptr.align_offset(WORD).min(len);
    let words = (len - head) / WORD;
    for i in (0..head).chain(head + words * WORD..len) {
        // SAFETY: i < len, so ptr + i is a byte of the caller's writable block (fn contract).
        unsafe { ptr.wrapping_add(i).write_volatile(0) };
    }
    let base = ptr.wrapping_add(head).cast::<usize>();
    for w in 0..words {
        // SAFETY: base is WORD-aligned (align_offset) and head + (w + 1) * WORD <= len, so base + w is an aligned
        // word inside the caller's writable block.
        unsafe { base.wrapping_add(w).write_volatile(0) };
    }
    compiler_fence(Ordering::SeqCst);
}

// SAFETY: every block handed out comes from `A` with the caller's layout and goes back to `A` with that same layout
// (`dealloc`), or is replaced by a fresh block from `A` holding the same prefix (`realloc`), so `A`'s contract is
// the caller's. The only memory access added is zeros written inside a live block its owner is giving up.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Zeroizing<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract (a non-zero size) is A's.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract (a non-zero size) is A's.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr is a live block of this allocator with `layout` (caller), its layout.size() bytes writable
        // until it is freed below.
        unsafe { wipe(ptr, layout.size()) };
        // SAFETY: the block came from A with `layout` (alloc, alloc_zeroed or realloc below).
        unsafe { self.0.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return core::ptr::null_mut();
        };
        // SAFETY: new_size is non-zero (caller), so new_layout is a valid non-zero layout.
        let new = unsafe { self.0.alloc(new_layout) };
        if !new.is_null() {
            // SAFETY: ptr is live for layout.size() bytes (caller) and new, a fresh block from A, for new_size; the
            // two are distinct blocks, so they do not overlap.
            unsafe { core::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size)) };
            // SAFETY: ptr is the caller's block of this allocator with `layout`, given up once realloc succeeds.
            unsafe { self.dealloc(ptr, layout) };
        }
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::System;
    use std::sync::Mutex;

    /// A freed block as the backing allocator received it: (address, size, every byte zero).
    type Freed = (usize, usize, bool);

    /// `System`, filling every new block with 0xA5 (so every byte it hands out is initialised and may be read back),
    /// recording each block it gets back, and refusing any block over `limit` bytes.
    struct Peek {
        freed: Mutex<Vec<Freed>>,
        limit: usize,
    }

    /// A fresh `Peek` refusing blocks over `limit` bytes, wrapped.
    fn peek(limit: usize) -> Zeroizing<Peek> {
        Zeroizing::new(Peek {
            freed: Mutex::new(Vec::new()),
            limit,
        })
    }

    // SAFETY: forwards to System with the caller's layout; a refusal is a null return, which GlobalAlloc allows.
    unsafe impl GlobalAlloc for Peek {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if layout.size() > self.limit {
                return core::ptr::null_mut();
            }
            // SAFETY: the caller's contract is System's.
            let p = unsafe { System.alloc(layout) };
            if !p.is_null() {
                // SAFETY: p is a fresh block of layout.size() writable bytes.
                unsafe { p.write_bytes(0xA5, layout.size()) };
            }
            p
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: a live block of Peek's, every byte initialised since alloc (0xA5, then the test's or the
            // wipe's writes).
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            let zero = bytes.iter().all(|b| *b == 0);
            let freed = (ptr.addr(), layout.size(), zero);
            self.freed.lock().expect("freed list").push(freed);
            // SAFETY: the block came from System with `layout`.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    fn freed(z: &Zeroizing<Peek>) -> Vec<Freed> {
        z.0.freed.lock().expect("freed list").clone()
    }

    /// A block of `size` bytes at `align` from `z`, every byte set to `byte`.
    fn block(z: &Zeroizing<Peek>, size: usize, align: usize, byte: u8) -> (*mut u8, Layout) {
        let layout = Layout::from_size_align(size, align).expect("layout");
        // SAFETY: a non-zero size.
        let p = unsafe { z.alloc(layout) };
        assert!(!p.is_null());
        // SAFETY: p is a fresh block of `size` writable bytes.
        unsafe { p.write_bytes(byte, size) };
        (p, layout)
    }

    /// The `len` bytes at `p`, copied out.
    fn read(p: *const u8, len: usize) -> Vec<u8> {
        // SAFETY: the tests pass live Peek blocks (every byte initialised) and lengths inside them.
        unsafe { std::slice::from_raw_parts(p, len) }.to_vec()
    }

    #[test]
    fn dealloc_wipes_every_byte_of_the_block_before_the_backing_allocator_gets_it() {
        let z = peek(usize::MAX);
        for size in [1, 7, 8, 9, 15, 63, 64, 65, 4097] {
            for align in [1, 8, 64] {
                let (p, layout) = block(&z, size, align, 0xFF);
                // SAFETY: p is z's live block with `layout`.
                unsafe { z.dealloc(p, layout) };
                assert_eq!(
                    freed(&z).last(),
                    Some(&(p.addr(), size, true)),
                    "{size}@{align}"
                );
            }
        }
    }

    #[test]
    fn wipe_zeroes_exactly_its_range_from_an_unaligned_start() {
        for (start, len) in [(0, 64), (1, 1), (3, 50), (5, 3), (7, 9), (1, 62)] {
            let mut buf = [0xFFu8; 64];
            // SAFETY: start + len <= 64: a range inside the live, writable buffer.
            unsafe { wipe(buf.as_mut_ptr().wrapping_add(start), len) };
            for (i, b) in buf.iter().enumerate() {
                let want = if (start..start + len).contains(&i) {
                    0
                } else {
                    0xFF
                };
                assert_eq!(*b, want, "byte {i} of wipe({start}, {len})");
            }
        }
    }

    #[test]
    fn realloc_growing_keeps_the_bytes_and_wipes_the_old_block() {
        let z = peek(usize::MAX);
        let (old, layout) = block(&z, 24, 8, 0);
        let pattern: Vec<u8> = (1..=24).collect();
        // SAFETY: old is a live block of 24 writable bytes and pattern holds 24.
        unsafe { core::ptr::copy_nonoverlapping(pattern.as_ptr(), old, 24) };
        // SAFETY: old is z's live block with `layout`; 4096 is non-zero.
        let new = unsafe { z.realloc(old, layout, 4096) };
        assert!(!new.is_null());
        assert_eq!(read(new, 24), pattern);
        assert_eq!(freed(&z), vec![(old.addr(), 24, true)]);
        // SAFETY: new is z's live block of 4096 bytes at align 8.
        unsafe { z.dealloc(new, Layout::from_size_align(4096, 8).expect("layout")) };
    }

    #[test]
    fn realloc_shrinking_keeps_the_prefix_and_wipes_the_whole_old_block() {
        let z = peek(usize::MAX);
        let (old, layout) = block(&z, 4096, 16, 0x5C);
        // SAFETY: old is z's live block with `layout`; 10 is non-zero.
        let new = unsafe { z.realloc(old, layout, 10) };
        assert!(!new.is_null());
        assert_eq!(read(new, 10), vec![0x5C; 10]);
        // The old block went back whole (its dropped tail included) and all zero.
        assert_eq!(freed(&z), vec![(old.addr(), 4096, true)]);
        // SAFETY: new is z's live block of 10 bytes at align 16.
        unsafe { z.dealloc(new, Layout::from_size_align(10, 16).expect("layout")) };
    }

    #[test]
    fn a_failed_realloc_leaves_the_old_block_live_and_untouched() {
        let z = peek(64);
        let (old, layout) = block(&z, 32, 8, 0x77);
        // SAFETY: old is z's live block with `layout`; 128 is non-zero.
        let new = unsafe { z.realloc(old, layout, 128) };
        assert!(new.is_null());
        assert!(freed(&z).is_empty());
        assert_eq!(read(old, 32), vec![0x77; 32]);
        // SAFETY: old is still z's live block with `layout`.
        unsafe { z.dealloc(old, layout) };
        assert_eq!(freed(&z), vec![(old.addr(), 32, true)]);
    }

    #[test]
    fn alloc_zeroed_forwards_a_zeroed_block() {
        let z = peek(usize::MAX);
        let layout = Layout::from_size_align(100, 8).expect("layout");
        // SAFETY: a non-zero size.
        let p = unsafe { z.alloc_zeroed(layout) };
        assert!(!p.is_null());
        assert_eq!(read(p, 100), vec![0; 100]);
        // SAFETY: p is z's live block with `layout`.
        unsafe { z.dealloc(p, layout) };
    }
}
