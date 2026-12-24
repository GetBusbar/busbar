// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only observing global allocator over `System` (`feature = "test-support"`).
//! Inspects freed bytes via OS memory copies (`/proc/self/mem` or `mach_vm_read_overwrite`) to avoid UB on uninitialized memory.

use std::alloc::{GlobalAlloc, Layout, System};
use std::marker::PhantomData;

/// Address and byte length of an allocation prefix watched for zeroization on free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watched {
    address: usize,
    len: usize,
}

impl Watched {
    pub fn of(bytes: &[u8]) -> Watched {
        Watched::at(bytes.as_ptr().addr(), bytes.len())
    }

    pub fn at(address: usize, len: usize) -> Watched {
        Watched { address, len }
    }

    pub fn address(&self) -> usize {
        self.address
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Live allocation about to be freed (or replaced during a watched `realloc`).
pub struct Freeing<'a> {
    pointer: *const u8,
    layout: Layout,
    reallocated: bool,
    _live: PhantomData<&'a ()>,
}

impl Freeing<'_> {
    pub fn address(&self) -> usize {
        self.pointer.addr()
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    pub fn reallocated(&self) -> bool {
        self.reallocated
    }

    /// Returns whether every byte in `watched` is zero via OS memory copy, or `None` if unsupported/mismatched.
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

#[cfg(target_os = "linux")]
static MEMORY: std::sync::OnceLock<Option<std::fs::File>> = std::sync::OnceLock::new();

/// Pre-opens `/proc/self/mem` on Linux so allocator hooks do not allocate on first read. A test that installs an
/// [`Observing`] allocator calls this before it watches anything: the open itself allocates and frees, which
/// would re-enter an observer that holds a lock.
pub fn prepare_os_copy() {
    #[cfg(target_os = "linux")]
    MEMORY.get_or_init(|| std::fs::File::open("/proc/self/mem").ok());
}

#[cfg(target_os = "linux")]
pub(crate) fn os_copy(address: usize, out: &mut [u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let memory = MEMORY
        .get_or_init(|| std::fs::File::open("/proc/self/mem").ok())
        .as_ref()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::Unsupported))?;
    memory.read_exact_at(out, address as u64)
}

#[cfg(target_os = "macos")]
pub(crate) fn os_copy(address: usize, out: &mut [u8]) -> std::io::Result<()> {
    // SAFETY: declarations match macOS `<mach/mach_vm.h>` and `<mach/mach_init.h>`.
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
    // SAFETY: `mach_task_self_` is initialized by the runtime before `main` and never mutated.
    let task = unsafe { MACH_TASK_SELF };
    let mut copied = 0u64;
    // SAFETY: kernel writes at most `out.len()` bytes into `out` and faults safely on unmapped source pages.
    let status = unsafe {
        mach_vm_read_overwrite(
            task,
            address as u64,
            out.len() as u64,
            out.as_mut_ptr().expose_provenance() as u64,
            &mut copied,
        )
    };
    if status == 0 && copied == out.len() as u64 {
        Ok(())
    } else {
        Err(std::io::Error::other("mach_vm_read_overwrite failed"))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn os_copy(_address: usize, _out: &mut [u8]) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// Safe allocation observation callbacks; panicking inside a hook aborts the process.
pub trait Observer: Sync {
    fn allocated(&self, address: usize, layout: Layout) {
        let _ = (address, layout);
    }

    fn freeing(&self, block: &Freeing<'_>) {
        let _ = block;
    }

    /// Return true to force allocate/copy/free on `realloc` so `freeing` can inspect the old block.
    fn sees_reallocation(&self, address: usize) -> bool {
        let _ = address;
        false
    }

    fn reallocated(&self, old: usize, new: usize, layout: Layout, new_size: usize) {
        let _ = (old, new, layout, new_size);
    }
}

// Aborts on drop if unwinding so panics never cross the `GlobalAlloc` boundary.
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

/// `GlobalAlloc` wrapper forwarding to `System` while invoking `Observer` hooks.
pub struct Observing<O> {
    observer: O,
}

impl<O: Observer> Observing<O> {
    pub const fn new(observer: O) -> Self {
        Observing { observer }
    }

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

// SAFETY: forwards to `System` under the caller's `GlobalAlloc` contract (or performs allocate/copy/free
// on watched `realloc`); hooks abort on unwind and inspect freed blocks only before deallocation.
unsafe impl<O: Observer> GlobalAlloc for Observing<O> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded verbatim under the caller's `GlobalAlloc` contract.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            hook(|| self.observer.allocated(pointer.addr(), layout));
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded verbatim under the caller's `GlobalAlloc` contract.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            hook(|| self.observer.allocated(pointer.addr(), layout));
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        self.freeing(pointer, layout, false);
        // SAFETY: forwarded verbatim under the caller's `GlobalAlloc` contract.
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let mut seen = false;
        hook(|| seen = self.observer.sees_reallocation(pointer.addr()));
        let new = if seen {
            // SAFETY: `GlobalAlloc::realloc` guarantees `new_size` is nonzero and fits `isize` when aligned.
            let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
            // SAFETY: `new_layout` is valid and nonzero.
            let new = unsafe { System.alloc(new_layout) };
            if !new.is_null() {
                // SAFETY: `pointer` and `new` are distinct live allocations of at least `min(size, new_size)` bytes.
                unsafe { std::ptr::copy_nonoverlapping(pointer, new, layout.size().min(new_size)) };
                self.freeing(pointer, layout, true);
                // SAFETY: `pointer` was allocated by `System` with `layout` and is freed once here.
                unsafe { System.dealloc(pointer, layout) };
            }
            new
        } else {
            // SAFETY: forwarded verbatim under the caller's `GlobalAlloc` contract.
            unsafe { System.realloc(pointer, layout, new_size) }
        };
        hook(|| {
            self.observer
                .reallocated(pointer.addr(), new.addr(), layout, new_size)
        });
        new
    }
}

// The test reads freed bytes back through the OS copy, which only these systems have.
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod tests {
    use std::alloc::{GlobalAlloc, Layout};
    use std::sync::Mutex;

    use super::{Freeing, Observer, Observing, Watched};

    #[derive(Default)]
    struct Seen {
        watched: Mutex<Option<Watched>>,
        zero: Mutex<Option<bool>>,
        sees: Mutex<bool>,
        copies: Mutex<u32>,
    }

    impl Observer for Seen {
        fn freeing(&self, block: &Freeing<'_>) {
            if let Some(watched) = *self.watched.lock().unwrap()
                && let Some(zero) = block.watched_is_zero(watched)
            {
                *self.zero.lock().unwrap() = Some(zero);
                if block.reallocated() {
                    *self.copies.lock().unwrap() += 1;
                }
            }
        }
        fn sees_reallocation(&self, _address: usize) -> bool {
            *self.sees.lock().unwrap()
        }
    }

    #[test]
    fn the_observing_allocator_forwards_and_reads_only_watched_prefixes() {
        let alloc = Observing::new(Seen::default());
        let layout = Layout::from_size_align(64, 8).unwrap();
        // SAFETY: valid nonzero layout, freed with the same layout below.
        let block = unsafe { alloc.alloc(layout) };
        assert!(!block.is_null());
        // SAFETY: `block` holds 64 writable bytes.
        unsafe { block.write_bytes(7, 64) };
        // SAFETY: first 16 bytes were initialized above.
        let bytes = unsafe { std::slice::from_raw_parts(block, 16) };
        *alloc.observer().watched.lock().unwrap() = Some(Watched::of(bytes));
        *alloc.observer().sees.lock().unwrap() = true;
        // SAFETY: `block` was allocated with `layout`; 128 is a valid new size.
        let grown = unsafe { alloc.realloc(block, layout, 128) };
        assert!(!grown.is_null());
        assert_eq!(
            *alloc.observer().zero.lock().unwrap(),
            Some(false),
            "the old block still held 7s"
        );
        assert_eq!(*alloc.observer().copies.lock().unwrap(), 1);
        // SAFETY: first 64 bytes were copied from `block`.
        let copied = unsafe { std::slice::from_raw_parts(grown, 64) };
        assert_eq!(copied, &[7; 64][..]);
        // SAFETY: `grown` holds 128 writable bytes.
        unsafe { grown.write_bytes(0, 128) };
        // SAFETY: first 16 bytes were initialized above.
        *alloc.observer().watched.lock().unwrap() = Some(Watched::of(unsafe {
            std::slice::from_raw_parts(grown, 16)
        }));
        let grown_layout = Layout::from_size_align(128, 8).unwrap();
        // SAFETY: `grown` was allocated with `grown_layout`.
        unsafe { alloc.dealloc(grown, grown_layout) };
        assert_eq!(*alloc.observer().zero.lock().unwrap(), Some(true));
        // SAFETY: valid nonzero layout, freed below.
        let zeroed = unsafe { alloc.alloc_zeroed(layout) };
        assert!(!zeroed.is_null());
        // SAFETY: `zeroed` was allocated with `layout`.
        unsafe { alloc.dealloc(zeroed, layout) };
    }
}
