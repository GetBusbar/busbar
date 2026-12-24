// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only watching global allocator (`feature = "test-support"`).
//! Counts allocations/frees and scans freed blocks via OS memory copy for canaries and non-zero bytes.
//!
//! ```ignore
//! #[global_allocator]
//! static A: Watch = Watch::new();
//! let freed = A.armed(b"canary-0123456789", || drop(secret));
//! assert_eq!(freed.blocks_containing_canary, 0);
//! let here = A.armed_here(b"", || parse(input));          // this thread's allocations only
//! assert_eq!(here.allocs, 0);
//! let wiped = A.armed(b"", || { A.block(key.as_ptr(), key.len()); drop(key) });
//! assert_eq!(wiped.block, Some(Block { nonzero: false, canary: false }));
//! ```
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

/// Allocation and free summary captured during one armed scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Freed {
    pub count: usize,
    pub bytes: usize,
    pub blocks_containing_canary: usize,
    pub nonzero_blocks: usize,
    pub allocs: usize,
    pub alloc_bytes: usize,
    pub largest_alloc: usize,
    pub block: Option<Block>,
}

/// Scan result for the block registered via [`Watch::block`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Block {
    pub nonzero: bool,
    pub canary: bool,
}

/// Global allocator wrapper that counts and scans allocations while armed.
#[derive(Debug)]
pub struct Watch {
    armed: AtomicBool,
    // Allocator calls now between their look at `armed` and their last write to a counter.
    in_flight: AtomicUsize,
    here_only: AtomicBool,
    canary: Mutex<&'static [u8]>,
    count: AtomicUsize,
    bytes: AtomicUsize,
    canary_blocks: AtomicUsize,
    nonzero_blocks: AtomicUsize,
    allocs: AtomicUsize,
    alloc_bytes: AtomicUsize,
    largest: AtomicUsize,
    block_at: AtomicPtr<u8>,
    block_len: AtomicUsize,
    // 0 = not freed; otherwise 1 | 2 (non-zero) | 4 (canary).
    block_seen: AtomicUsize,
}

// Serializes armed scopes so concurrent tests do not share counters.
static SCOPE: Mutex<()> = Mutex::new(());

std::thread_local! {
    static SCANNING: Cell<bool> = const { Cell::new(false) };
    static HERE: Cell<bool> = const { Cell::new(false) };
}

impl Default for Watch {
    fn default() -> Self {
        Self::new()
    }
}

impl Watch {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            here_only: AtomicBool::new(false),
            canary: Mutex::new(&[]),
            count: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            canary_blocks: AtomicUsize::new(0),
            nonzero_blocks: AtomicUsize::new(0),
            allocs: AtomicUsize::new(0),
            alloc_bytes: AtomicUsize::new(0),
            largest: AtomicUsize::new(0),
            block_at: AtomicPtr::new(std::ptr::null_mut()),
            block_len: AtomicUsize::new(0),
            block_seen: AtomicUsize::new(0),
        }
    }

    /// Runs `f` while counting and scanning allocations across all threads.
    pub fn armed(&self, canary: &'static [u8], f: impl FnOnce()) -> Freed {
        self.scope(canary, false, f)
    }

    /// Runs `f` while counting only the calling thread (`Watch::block` still watches all threads).
    pub fn armed_here(&self, canary: &'static [u8], f: impl FnOnce()) -> Freed {
        self.scope(canary, true, f)
    }

    /// Watches the first `len` bytes of the allocation at `at` when it is freed on any thread.
    pub fn block(&self, at: *const u8, len: usize) {
        self.block_seen.store(0, Ordering::SeqCst);
        self.block_len.store(len, Ordering::SeqCst);
        self.block_at.store(at.cast_mut(), Ordering::SeqCst);
    }

    fn scope(&self, canary: &'static [u8], here: bool, f: impl FnOnce()) -> Freed {
        assert!(
            canary.len() <= CARRY + 1,
            "a canary longer than the sweep carries over could be missed"
        );
        let _scope = SCOPE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for c in [
            &self.count,
            &self.bytes,
            &self.canary_blocks,
            &self.nonzero_blocks,
            &self.allocs,
            &self.alloc_bytes,
            &self.largest,
            &self.block_seen,
        ] {
            c.store(0, Ordering::SeqCst);
        }
        self.block_at.store(std::ptr::null_mut(), Ordering::SeqCst);
        *self
            .canary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = canary;
        // The OS copy the scan reads freed blocks through is opened now, never inside an armed scope's free.
        crate::test_alloc::prepare_os_copy();
        self.here_only.store(here, Ordering::SeqCst);
        struct Disarm<'a>(&'a Watch);
        impl Drop for Disarm<'_> {
            fn drop(&mut self) {
                self.0.armed.store(false, Ordering::SeqCst);
                // Another thread's call that saw the scope armed still counts in it, never in the next one.
                while self.0.in_flight.load(Ordering::SeqCst) != 0 {
                    std::thread::yield_now();
                }
                self.0
                    .block_at
                    .store(std::ptr::null_mut(), Ordering::SeqCst);
                let _ = HERE.try_with(|h| h.set(false));
            }
        }
        let disarm = Disarm(self);
        let _ = HERE.try_with(|h| h.set(here));
        self.armed.store(true, Ordering::SeqCst);
        f();
        drop(disarm);
        let seen = self.block_seen.load(Ordering::SeqCst);
        Freed {
            count: self.count.load(Ordering::SeqCst),
            bytes: self.bytes.load(Ordering::SeqCst),
            blocks_containing_canary: self.canary_blocks.load(Ordering::SeqCst),
            nonzero_blocks: self.nonzero_blocks.load(Ordering::SeqCst),
            allocs: self.allocs.load(Ordering::SeqCst),
            alloc_bytes: self.alloc_bytes.load(Ordering::SeqCst),
            largest_alloc: self.largest.load(Ordering::SeqCst),
            block: (seen != 0).then_some(Block {
                nonzero: seen & 2 != 0,
                canary: seen & 4 != 0,
            }),
        }
    }

    fn counting(&self) -> bool {
        self.armed.load(Ordering::SeqCst)
            && (!self.here_only.load(Ordering::SeqCst) || HERE.try_with(Cell::get).unwrap_or(false))
    }

    /// Whether a scope is armed; while the guard lives, that scope does not end.
    fn enter(&self) -> Option<InFlight<'_>> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let entered = InFlight(self);
        self.armed.load(Ordering::SeqCst).then_some(entered)
    }

    fn allocated(&self, size: usize) {
        let entered = self.enter();
        if entered.is_some() && self.counting() {
            self.allocs.fetch_add(1, Ordering::SeqCst);
            self.alloc_bytes.fetch_add(size, Ordering::SeqCst);
            self.largest.fetch_max(size, Ordering::SeqCst);
        }
    }

    fn canary(&self) -> &'static [u8] {
        *self
            .canary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn scan(&self, address: usize, size: usize) {
        self.count.fetch_add(1, Ordering::SeqCst);
        self.bytes.fetch_add(size, Ordering::SeqCst);
        let (nonzero, canary) = sweep(address, size, self.canary());
        if nonzero {
            self.nonzero_blocks.fetch_add(1, Ordering::SeqCst);
        }
        if canary {
            self.canary_blocks.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn read_block(&self, address: usize, len: usize) {
        let mut seen = 1;
        let (nonzero, canary) = sweep(address, len, self.canary());
        if nonzero {
            seen |= 2;
        }
        if canary {
            seen |= 4;
        }
        self.block_seen.store(seen, Ordering::SeqCst);
    }
}

struct InFlight<'a>(&'a Watch);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Bytes of one copy looked at again with the next: one less than the longest canary a scope takes.
const CARRY: usize = 4095;

// Scans `len` bytes at `address` via OS copy (stack buffers only) to avoid UB on uninitialized memory.
fn sweep(address: usize, len: usize, canary: &[u8]) -> (bool, bool) {
    let mut buffer = [0u8; CARRY + 4096];
    let mut carried = 0;
    let (mut nonzero, mut found) = (false, false);
    let mut at = 0;
    while at < len {
        let n = (buffer.len() - carried).min(len - at);
        let copied = address.checked_add(at).is_some_and(|from| {
            crate::test_alloc::os_copy(from, &mut buffer[carried..carried + n]).is_ok()
        });
        if !copied {
            // A block that was not read counts as dirty, never as wiped. Only these systems have an OS copy at all.
            let readable = cfg!(any(target_os = "linux", target_os = "macos"));
            return (readable, readable && !canary.is_empty());
        }
        let window = &buffer[..carried + n];
        nonzero |= window[carried..].iter().any(|b| *b != 0);
        found |= !canary.is_empty()
            && canary.len() <= window.len()
            && window.windows(canary.len()).any(|w| w == canary);
        at += n;
        // Keep the tail, so a canary that straddles two copies is still seen.
        let keep = canary.len().saturating_sub(1).min(CARRY).min(window.len());
        buffer.copy_within(carried + n - keep..carried + n, 0);
        carried = keep;
    }
    (nonzero, found)
}

// SAFETY: every call forwards to `System` with the caller's own arguments (a watched `realloc`
// as the documented default: a new block, the old one copied and then freed through `dealloc`);
// `dealloc` only reads the block before forwarding it.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.allocated(layout.size());
        // SAFETY: the caller's contract, forwarded.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.allocated(layout.size());
        // SAFETY: the caller's contract, forwarded.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !self.armed.load(Ordering::SeqCst) {
            // SAFETY: the caller's contract, forwarded.
            return unsafe { System.realloc(ptr, layout, new_size) };
        }
        // SAFETY: the caller's contract: `new_size` is non-zero and, rounded up to `layout`'s
        // alignment, does not overflow `isize`, so this layout is valid.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: a non-zero-sized layout, as above.
        let new = unsafe { self.alloc(new_layout) };
        if !new.is_null() {
            // SAFETY: `ptr` is live for `layout.size()` bytes and `new` for `new_size`; they are
            // distinct blocks.
            unsafe { std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size)) };
            // SAFETY: the old block is freed once, with the layout it was allocated with.
            unsafe { self.dealloc(ptr, layout) };
        }
        new
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(_in_flight) = self.enter() {
            let entered = SCANNING.try_with(|s| !s.replace(true)).unwrap_or(false);
            if entered {
                // The block is live until the forward below; its bytes are copied out by the OS (`sweep`).
                if self.counting() {
                    self.scan(ptr.addr(), layout.size());
                }
                if !ptr.is_null()
                    && self
                        .block_at
                        .compare_exchange(
                            ptr,
                            std::ptr::null_mut(),
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        )
                        .is_ok()
                {
                    let len = self.block_len.load(Ordering::SeqCst).min(layout.size());
                    self.read_block(ptr.addr(), len);
                }
                let _ = SCANNING.try_with(|s| s.set(false));
            }
        }
        // SAFETY: the caller's contract, forwarded.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod tests {
    #[test]
    fn fix1_a_block_the_sweep_could_not_read_counts_as_dirty() {
        crate::test_alloc::prepare_os_copy();
        assert_eq!(super::sweep(1, 16, b"canary"), (true, true), "unmapped");
        assert_eq!(super::sweep(1, 16, b""), (true, false), "no canary to miss");
        let wiped = core::hint::black_box([0u8; 64]);
        let read = super::sweep(wiped.as_ptr().addr(), wiped.len(), b"canary");
        assert_eq!(read, (false, false), "a block that was read and is zero");
        // A canary of hundreds of bytes, over the end of the first copy.
        let canary: Vec<u8> = (0..600u32).map(|at| (at % 251) as u8 + 1).collect();
        let mut block = vec![0u8; 3 * 4096];
        let at = super::CARRY + 4096 - canary.len() / 2;
        block[at..at + canary.len()].copy_from_slice(&canary);
        let read = super::sweep(block.as_ptr().addr(), block.len(), &canary);
        assert_eq!(read, (true, true), "a canary that straddles two copies");
    }
}
