// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test code only (feature `test-support`): an observing global allocator for core crates' test binaries
//! (busbar-contract's allocation and payload probes, busbar-core-connector's allocation counts and wipe proofs).
//! A `#[global_allocator]` is an `unsafe impl GlobalAlloc`, which no safe API offers; here it is written once over
//! `System`, and each crate observes through the safe [`Observer`] hooks.
//!
//! Soundness kept here, not by the observers:
//! - every call is forwarded to `System` unchanged (or, for a reallocation the observer asks to see, as the
//!   allocate/copy/free `GlobalAlloc::realloc` documents);
//! - no hook can unwind out of the allocator (a global allocator must not unwind): a panicking hook aborts;
//! - a freed block's bytes are never read as Rust values (they may hold uninitialised bytes): the operating system
//!   copies them out (`/proc/self/mem` on Linux, `mach_vm_read_overwrite` on macOS), as a debugger would.
//!
//! `unsafe` here: `GlobalAlloc` for `Observing` and its four fns, their forwarding calls to `System`, the
//! realloc's new layout, copy and free, and (macOS) the kernel copy's declaration, task port and call.

use std::alloc::{GlobalAlloc, Layout, System};
use std::marker::PhantomData;

/// A prefix of an allocation a test watches: its start address and length, nothing else (no pointer). A [`Freeing`]
/// block copies it out through the operating system only when the block starts at that address and holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watched {
    address: usize,
    len: usize,
}

impl Watched {
    /// The prefix `bytes` covers: `bytes` must start at the allocation's base for a [`Freeing`] block to read it.
    pub fn of(bytes: &[u8]) -> Watched {
        Watched::at(bytes.as_ptr().addr(), bytes.len())
    }

    /// The `len` bytes at `address` (an allocation's base, its spare capacity included).
    pub fn at(address: usize, len: usize) -> Watched {
        Watched { address, len }
    }

    /// The start address.
    pub fn address(&self) -> usize {
        self.address
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the prefix is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// A block about to be freed (or left by a reallocation the observer asked to see), still live for the hook.
pub struct Freeing<'a> {
    pointer: *const u8,
    layout: Layout,
    reallocated: bool,
    _live: PhantomData<&'a ()>,
}

impl Freeing<'_> {
    /// The block's start address.
    pub fn address(&self) -> usize {
        self.pointer.addr()
    }

    /// The block's layout.
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// Whether the block is the old block of a reallocation (its bytes were copied into the new one first).
    pub fn reallocated(&self) -> bool {
        self.reallocated
    }

    /// Whether every byte of `watched` is zero, when `watched` starts this block and fits in it and the operating
    /// system can copy the bytes out (Linux, macOS); None otherwise. The block is live for the hook, so its pages
    /// are mapped; the copy never reads it as Rust values.
    pub fn watched_is_zero(&self, watched: Watched) -> Option<bool> {
        if watched.address != self.address() || watched.len > self.layout.size() {
            return None;
        }
        let mut chunk = [0u8; 512];
        let mut at = 0;
        while at < watched.len {
            let n = chunk.len().min(watched.len - at);
            os_copy(watched.address.checked_add(at)?, &mut chunk[..n]).ok()?;
            if chunk[..n].iter().any(|byte| *byte != 0) {
                return Some(false);
            }
            at += n;
        }
        Some(true)
    }
}

/// Copies `out.len()` bytes of this process's memory at `address` into `out` through the operating system, as a
/// debugger reads another process: the bytes are never read as Rust values, so uninitialised ones are no hazard.
#[cfg(target_os = "linux")]
static MEMORY: std::sync::OnceLock<Option<std::fs::File>> = std::sync::OnceLock::new();

/// Opens what [`os_copy`] reads through, so the first copy inside an allocator hook allocates nothing.
pub(crate) fn prepare_os_copy() {
    #[cfg(target_os = "linux")]
    MEMORY.get_or_init(|| std::fs::File::open("/proc/self/mem").ok());
}

#[cfg(target_os = "linux")]
pub(crate) fn os_copy(address: usize, out: &mut [u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    // Opened once per process (its own allocation happens the first time only, or in `prepare_os_copy`).
    let memory = MEMORY
        .get_or_init(|| std::fs::File::open("/proc/self/mem").ok())
        .as_ref()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::Unsupported))?;
    memory.read_exact_at(out, address as u64)
}

/// Copies `out.len()` bytes of this process's memory at `address` into `out` through the kernel
/// (`mach_vm_read_overwrite` on this task): the bytes are never read as Rust values.
#[cfg(target_os = "macos")]
pub(crate) fn os_copy(address: usize, out: &mut [u8]) -> std::io::Result<()> {
    // SAFETY: the declarations are the Mach VM API as <mach/mach_vm.h> and <mach/mach_init.h> state them
    // (vm_map_t and mach_port_t are 32-bit ports; addresses and sizes are 64-bit; kern_return_t is an int).
    unsafe extern "C" {
        #[link_name = "mach_task_self_"]
        static MACH_TASK_SELF: u32;
        fn mach_vm_read_overwrite(
            target: u32,
            address: u64,
            size: u64,
            data: u64,
            outsize: *mut u64,
        ) -> i32;
    }
    // SAFETY: `mach_task_self_` is the process's own task port, set by the runtime before `main` and never written
    // again; reading the u32 races with nothing.
    let task = unsafe { MACH_TASK_SELF };
    let mut copied = 0u64;
    // SAFETY: the kernel writes at most `out.len()` bytes into `out`, which is live, exclusively borrowed and that
    // long; it reads the source through this task's page tables, failing (not faulting) on an unmapped address, and
    // never as a Rust read; `copied` is a writable output.
    let status = unsafe {
        mach_vm_read_overwrite(
            task,
            address as u64,
            out.len() as u64,
            out.as_mut_ptr().addr() as u64,
            &mut copied,
        )
    };
    if status == 0 && copied == out.len() as u64 {
        Ok(())
    } else {
        Err(std::io::Error::other("mach_vm_read_overwrite failed"))
    }
}

/// No operating-system copy here: watched prefixes read as unknown.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn os_copy(_address: usize, _out: &mut [u8]) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// What a test binary observes of every allocation. Every hook is safe and may allocate (a nested allocation goes
/// through the hooks again; an observer that must not count it guards itself). A hook that panics aborts the
/// process: an allocator must not unwind.
pub trait Observer: Sync {
    /// After `layout` was allocated at `address` (a null failure is not reported; a reallocation is reported by
    /// [`Observer::reallocated`] alone).
    fn allocated(&self, address: usize, layout: Layout) {
        let _ = (address, layout);
    }

    /// Before `block` is freed (also the old block of a reallocation [`Observer::sees_reallocation`] asked for).
    fn freeing(&self, block: &Freeing<'_>) {
        let _ = block;
    }

    /// Whether a reallocation of the block at `address` must go through allocate/copy/free, so that
    /// [`Observer::freeing`] sees the old block before it is released.
    fn sees_reallocation(&self, address: usize) -> bool {
        let _ = address;
        false
    }

    /// After the block at `old` (of `layout`) was reallocated to `new` with `new_size` bytes (`new` is 0 when the
    /// reallocation failed, which leaves `old` live).
    fn reallocated(&self, old: usize, new: usize, layout: Layout, new_size: usize) {
        let _ = (old, new, layout, new_size);
    }
}

/// Aborts the process if dropped while unwinding: a hook's panic never leaves the allocator.
struct NoUnwind;

impl Drop for NoUnwind {
    fn drop(&mut self) {
        if std::thread::panicking() {
            std::process::abort();
        }
    }
}

fn hook(run: impl FnOnce()) {
    let guard = NoUnwind;
    run();
    std::mem::forget(guard);
}

/// The observing allocator: `System`, with `O`'s hooks around every call.
pub struct Observing<O> {
    observer: O,
}

impl<O: Observer> Observing<O> {
    /// The allocator over `observer` (a `#[global_allocator]` static).
    pub const fn new(observer: O) -> Self {
        Observing { observer }
    }

    /// The observer.
    pub fn observer(&self) -> &O {
        &self.observer
    }

    fn freeing(&self, pointer: *mut u8, layout: Layout, reallocated: bool) {
        let block = Freeing {
            pointer,
            layout,
            reallocated,
            _live: PhantomData,
        };
        hook(|| self.observer.freeing(&block));
    }
}

// SAFETY: every operation forwards its arguments to `System` under the caller's own `GlobalAlloc` contract; the
// only change is a reallocation the observer asks to see, done as `GlobalAlloc::realloc` documents its default
// (allocate the new layout, copy the smaller size, free the old block), which keeps every guarantee. Hooks cannot
// unwind (`hook`), and they read a block only through `Freeing`, before it is freed.
unsafe impl<O: Observer> GlobalAlloc for Observing<O> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded verbatim under the caller's allocator contract.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            hook(|| self.observer.allocated(pointer.addr(), layout));
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded verbatim under the caller's allocator contract.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            hook(|| self.observer.allocated(pointer.addr(), layout));
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        self.freeing(pointer, layout, false);
        // SAFETY: forwarded verbatim under the caller's allocator contract.
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let mut seen = false;
        hook(|| seen = self.observer.sees_reallocation(pointer.addr()));
        let new = if seen {
            // SAFETY: the realloc contract guarantees `new_size`, rounded up to `layout.align()`, does not overflow
            // isize and is nonzero, so this is a valid layout.
            let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
            // SAFETY: a valid, nonzero layout.
            let new = unsafe { System.alloc(new_layout) };
            if !new.is_null() {
                // SAFETY: the old block is live with `layout.size()` bytes and the new one has `new_size`; they are
                // distinct allocations, so copying the smaller size stays inside both and does not overlap.
                unsafe { std::ptr::copy_nonoverlapping(pointer, new, layout.size().min(new_size)) };
                self.freeing(pointer, layout, true);
                // SAFETY: the old block was allocated by `System` with `layout`, and is freed exactly once, here.
                unsafe { System.dealloc(pointer, layout) };
            }
            new
        } else {
            // SAFETY: forwarded verbatim under the caller's allocator contract.
            unsafe { System.realloc(pointer, layout, new_size) }
        };
        hook(|| {
            self.observer
                .reallocated(pointer.addr(), new.addr(), layout, new_size)
        });
        new
    }
}

#[cfg(test)]
mod tests {
    use std::alloc::{GlobalAlloc, Layout};
    use std::sync::Mutex;

    use super::{Freeing, Observer, Observing, Watched};

    /// Records what the hooks saw, for the one block under test.
    #[derive(Default)]
    struct Seen {
        watched: Mutex<Option<Watched>>,
        zero: Mutex<Option<bool>>,
        sees: Mutex<bool>,
        copies: Mutex<u32>,
    }

    impl Observer for Seen {
        fn freeing(&self, block: &Freeing<'_>) {
            if let Some(watched) = *self.watched.lock().unwrap() {
                if let Some(zero) = block.watched_is_zero(watched) {
                    *self.zero.lock().unwrap() = Some(zero);
                    if block.reallocated() {
                        *self.copies.lock().unwrap() += 1;
                    }
                }
            }
        }
        fn sees_reallocation(&self, _address: usize) -> bool {
            *self.sees.lock().unwrap()
        }
    }

    /// The four calls forward to `System`; a watched block reads zero only when wiped; a seen reallocation copies
    /// the bytes and shows the old block; a prefix that does not start the block is never read.
    #[test]
    fn the_observing_allocator_forwards_and_reads_only_watched_prefixes() {
        let alloc = Observing::new(Seen::default());
        let layout = Layout::from_size_align(64, 8).unwrap();
        // SAFETY: (test) a valid nonzero layout; the block is used and freed with that layout below.
        let block = unsafe { alloc.alloc(layout) };
        assert!(!block.is_null());
        // SAFETY: (test) the block holds 64 writable bytes.
        unsafe { block.write_bytes(7, 64) };
        // SAFETY: (test) 64 initialised bytes of the live block.
        let bytes = unsafe { std::slice::from_raw_parts(block, 16) };
        *alloc.observer().watched.lock().unwrap() = Some(Watched::of(bytes));
        // A seen reallocation: allocate, copy, show the old block, free it.
        *alloc.observer().sees.lock().unwrap() = true;
        // SAFETY: (test) the block was allocated here with `layout`; 128 is a valid new size.
        let grown = unsafe { alloc.realloc(block, layout, 128) };
        assert!(!grown.is_null());
        assert_eq!(
            *alloc.observer().zero.lock().unwrap(),
            Some(false),
            "the old block still held 7s"
        );
        assert_eq!(*alloc.observer().copies.lock().unwrap(), 1);
        // SAFETY: (test) the copied prefix of the new block.
        assert_eq!(
            unsafe { std::slice::from_raw_parts(grown, 64) },
            &[7; 64][..]
        );
        // A wiped block reads zero.
        // SAFETY: (test) the new block holds 128 writable bytes.
        unsafe { grown.write_bytes(0, 128) };
        // SAFETY: (test) 16 initialised bytes of the live block.
        *alloc.observer().watched.lock().unwrap() = Some(Watched::of(unsafe {
            std::slice::from_raw_parts(grown, 16)
        }));
        let grown_layout = Layout::from_size_align(128, 8).unwrap();
        // SAFETY: (test) allocated by this allocator with `grown_layout`.
        unsafe { alloc.dealloc(grown, grown_layout) };
        assert_eq!(*alloc.observer().zero.lock().unwrap(), Some(true));
        // A zeroed allocation forwards too.
        // SAFETY: (test) a valid nonzero layout, freed below with it.
        let zeroed = unsafe { alloc.alloc_zeroed(layout) };
        assert!(!zeroed.is_null());
        // SAFETY: (test) allocated by this allocator with `layout`.
        unsafe { alloc.dealloc(zeroed, layout) };
    }
}
