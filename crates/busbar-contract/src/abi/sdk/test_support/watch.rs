// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WATCH ROW (SDK-SAFE-TEST-HOST §3.4): the one `GlobalAlloc` in test code. While a test holds
//! it armed, allocations and frees contribute their size. Byte observations cover only initialized
//! prefixes registered with [`Watch::block`]. The scope serializes registration and observations
//! so a callback cannot read a later scope's canary or registration.
//!
//! ```ignore
//! #[global_allocator]
//! static A: Watch = Watch::new();
//! let here = A.armed_here(b"", || parse(input));
//! assert_eq!(here.allocs, 0);
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// What one armed scope allocated and freed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Freed {
    /// Blocks freed.
    pub count: usize,
    /// Their bytes.
    pub bytes: usize,
    /// Registered initialized prefixes inspected when their allocation was freed.
    pub inspected_blocks: usize,
    /// Of the inspected prefixes, those that still held the canary.
    pub blocks_containing_canary: usize,
    /// Of the inspected prefixes, those that held any non-zero byte.
    pub nonzero_blocks: usize,
    /// Blocks allocated (`alloc`, `alloc_zeroed`, and the new block of each `realloc`, whose old
    /// block is counted freed).
    pub allocs: usize,
    /// Their bytes (live bytes at the end = `alloc_bytes - bytes`, for blocks of this scope).
    pub alloc_bytes: usize,
    /// The largest one asked for.
    pub largest_alloc: usize,
    /// What the block named by [`Watch::block`] held when it was freed; `None` if it was not
    /// freed in the scope (or none was named).
    pub block: Option<Block>,
}

/// What a watched block held as it was freed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Block {
    /// A byte of its watched prefix was non-zero.
    pub nonzero: bool,
    /// Its watched prefix held the canary.
    pub canary: bool,
}

/// The system allocator, watched while armed.
#[derive(Debug)]
pub struct Watch {
    // Even values are disarmed; each armed scope has a different odd value.
    epoch: AtomicUsize,
    state: Mutex<Option<Scope>>,
}

#[derive(Debug)]
struct Scope {
    here: bool,
    canary: &'static [u8],
    watched: Option<(usize, usize)>,
    freed: Freed,
}

static SCOPE: Mutex<()> = Mutex::new(());
std::thread_local! {
    static HERE: Cell<bool> = const { Cell::new(false) };
    static INSIDE: Cell<bool> = const { Cell::new(false) };
}

impl Default for Watch {
    fn default() -> Self {
        Self::new()
    }
}

impl Watch {
    /// An unarmed system allocator.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            epoch: AtomicUsize::new(0),
            state: Mutex::new(None),
        }
    }

    /// Count allocations and frees across all threads. Inspect only registered initialized prefixes.
    pub fn armed(&self, canary: &'static [u8], f: impl FnOnce()) -> Freed {
        self.scope(canary, false, f)
    }

    /// As [`Self::armed`], counting the calling thread only. A named block is inspected on any thread.
    pub fn armed_here(&self, canary: &'static [u8], f: impl FnOnce()) -> Freed {
        self.scope(canary, true, f)
    }

    /// Inside an armed scope, observe the prefix of the block at `at` when it is freed.
    ///
    /// # Safety
    /// `at` must be the base of a live allocation from this watch. Its first `len` bytes must
    /// remain initialized through deallocation or reallocation while registered. This includes
    /// any type padding. Registering another block replaces the previous registration.
    pub unsafe fn block(&self, at: *const u8, len: usize) {
        self.observe(|scope| {
            scope.freed.block = None;
            scope.watched = Some((at.addr(), len));
        });
    }

    fn scope(&self, canary: &'static [u8], here: bool, f: impl FnOnce()) -> Freed {
        let _serial = SCOPE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Scope {
            here,
            canary,
            watched: None,
            freed: Freed::default(),
        });
        struct Disarm<'a>(&'a Watch);
        impl Disarm<'_> {
            fn finish(&self) -> Option<Scope> {
                let mut state = self
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.is_some() {
                    self.0.epoch.fetch_add(1, Ordering::SeqCst);
                    let _ = HERE.try_with(|h| h.set(false));
                }
                state.take()
            }
        }
        impl Drop for Disarm<'_> {
            fn drop(&mut self) {
                let _ = self.finish();
            }
        }
        let guard = Disarm(self);
        let _ = HERE.try_with(|h| h.set(here));
        self.epoch.fetch_add(1, Ordering::SeqCst);
        f();
        let state = guard.finish().expect("armed scope");
        state.freed
    }

    fn observe(&self, record: impl FnOnce(&mut Scope)) {
        self.observe_at(self.epoch.load(Ordering::SeqCst), record);
    }

    fn observe_at(&self, epoch: usize, record: impl FnOnce(&mut Scope)) {
        if epoch.is_multiple_of(2) {
            return;
        }
        let _ = INSIDE.try_with(|inside| {
            if inside.replace(true) {
                return;
            }
            {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.epoch.load(Ordering::SeqCst) == epoch {
                    if let Some(scope) = &mut *state {
                        record(scope);
                    }
                }
            }
            inside.set(false);
        });
    }
}

impl Scope {
    fn counting(&self) -> bool {
        !self.here || HERE.try_with(Cell::get).unwrap_or(false)
    }

    fn allocated(&mut self, size: usize) {
        if self.counting() {
            self.freed.allocs = self.freed.allocs.saturating_add(1);
            self.freed.alloc_bytes = self.freed.alloc_bytes.saturating_add(size);
            self.freed.largest_alloc = self.freed.largest_alloc.max(size);
        }
    }

    fn released(&mut self, ptr: *mut u8, size: usize) {
        let count = self.counting();
        let prefix = self
            .watched
            .filter(|(at, _)| *at == ptr.addr())
            .map(|(_, len)| len.min(size));
        if !count && prefix.is_none() {
            return;
        }
        if prefix.is_some() {
            self.watched = None;
        }
        if count {
            self.freed.count = self.freed.count.saturating_add(1);
            self.freed.bytes = self.freed.bytes.saturating_add(size);
        }
        if let Some(len) = prefix {
            // SAFETY: registration requires this prefix to stay initialized until the allocating
            // watch frees the block. The scope lock protects the registration and the callback
            // still owns the live allocation. No other bytes of the allocation are inspected.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
            let block = Block {
                nonzero: bytes.iter().any(|&b| b != 0),
                canary: !self.canary.is_empty()
                    && bytes.windows(self.canary.len()).any(|w| w == self.canary),
            };
            self.freed.block = Some(block);
            self.freed.inspected_blocks = self.freed.inspected_blocks.saturating_add(1);
            self.freed.nonzero_blocks = self
                .freed
                .nonzero_blocks
                .saturating_add(usize::from(block.nonzero));
            self.freed.blocks_containing_canary = self
                .freed
                .blocks_containing_canary
                .saturating_add(usize::from(block.canary));
        }
    }
}

// SAFETY: successful allocations and deallocations use System and their original layouts.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.observe(|s| s.allocated(layout.size()));
        // SAFETY: forwarded caller contract.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.observe(|s| s.allocated(layout.size()));
        // SAFETY: forwarded caller contract.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.observe(|s| s.released(ptr, layout.size()));
        // SAFETY: the caller owns this block with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let epoch = self.epoch.load(Ordering::SeqCst);
        if epoch.is_multiple_of(2) {
            // SAFETY: forwarded caller contract.
            return unsafe { System.realloc(ptr, layout, new_size) };
        }
        // The realloc contract guarantees this layout is valid, so the checked constructor
        // never refuses it; a refusal would be an allocation failure.
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return std::ptr::null_mut();
        };
        // SAFETY: caller guarantees nonzero size.
        let new = unsafe { System.alloc(new_layout) };
        if !new.is_null() {
            self.observe_at(epoch, |s| {
                s.allocated(new_size);
                s.released(ptr, layout.size());
            });
            // SAFETY: disjoint live blocks of the stated sizes. Raw copy preserves initialization.
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                System.dealloc(ptr, layout);
            }
        }
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_callback_from_a_finished_scope_cannot_change_the_next_report() {
        let watch = Watch::new();
        let mut previous = 0;
        watch.armed(b"first", || previous = watch.epoch.load(Ordering::SeqCst));
        let report = watch.armed(b"second", || {
            watch.observe_at(previous, |scope| scope.allocated(10));
            watch.observe(|scope| scope.allocated(3));
        });
        assert_eq!(report.allocs, 1);
        assert_eq!(report.alloc_bytes, 3);
    }

    #[test]
    fn only_the_registered_initialized_prefix_contributes_content_observations() {
        let watch = Watch::new();
        let layout = Layout::from_size_align(64, 1).unwrap();
        let report = watch.armed_here(b"known", || {
            // SAFETY: these nonzero layouts are allocated and released through the same watch.
            // Only the explicitly initialized prefix is registered.
            unsafe {
                let opaque = watch.alloc(layout);
                assert!(!opaque.is_null());
                watch.dealloc(opaque, layout);
                let owned = watch.alloc(layout);
                assert!(!owned.is_null());
                std::ptr::copy_nonoverlapping(b"known".as_ptr(), owned, 5);
                watch.block(owned, 5);
                watch.dealloc(owned, layout);
            }
        });
        assert_eq!(report.count, 2);
        assert_eq!(report.bytes, 128);
        assert_eq!(report.inspected_blocks, 1);
        assert_eq!(report.blocks_containing_canary, 1);
        assert_eq!(
            report.block,
            Some(Block {
                nonzero: true,
                canary: true
            })
        );
    }
}
