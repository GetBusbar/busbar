// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LIB TESTS' KIT: a worker runtime and the allocation and wipe observers.

/// A current-thread runtime, as a worker runs: its reactor and its clock, and no other thread.
pub fn worker() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[derive(Clone, Copy, Default)]
struct WipeWatch {
    pointer: usize,
    len: usize,
    second: usize,
    second_len: usize,
    first_result: Option<bool>,
    second_result: Option<bool>,
}

thread_local! {
    static WIPE_WATCH: std::cell::Cell<WipeWatch> = const { std::cell::Cell::new(WipeWatch {
        pointer: 0, len: 0, second: 0, second_len: 0, first_result: None, second_result: None,
    }) };
    /// Heap allocations made on this thread (`alloc`; `alloc_zeroed` and `realloc` go through it).
    static ALLOCATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Bytes those allocations asked for, on this thread.
    static ALLOCATED_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Bytes this thread holds through this allocator: what it allocated less what it freed.
    static HELD_BYTES: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    /// While set ([`heap_sites_during`]), each counted allocation on this thread records where it
    /// was made.
    static SITES_ARMED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Set while a site is being recorded: the recording's own allocations are neither counted nor
    /// recorded.
    static RECORDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The recorded sites: the allocation's size, then the frames of its backtrace that name this
    /// workspace.
    static SITES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// [`heap_during`], and for each allocation counted, where it was made (its size and the
/// backtrace frames that name a busbar crate, outside this kit): a diagnostic for a failure
/// message, never part of a verdict.
pub fn heap_sites_during<T>(run: impl FnOnce() -> T) -> (T, u64, u64, Vec<String>) {
    let _ = SITES.try_with(|sites| sites.borrow_mut().clear());
    SITES_ARMED.with(|armed| armed.set(true));
    let (result, calls, bytes) = heap_during(run);
    SITES_ARMED.with(|armed| armed.set(false));
    let sites = SITES
        .try_with(|sites| std::mem::take(&mut *sites.borrow_mut()))
        .unwrap_or_default();
    (result, calls, bytes, sites)
}

/// Record the site of one allocation of `size` bytes, when armed; the recording's own
/// allocations go through [`RECORDING`] uncounted.
fn record_site(size: usize) {
    if !SITES_ARMED.try_with(std::cell::Cell::get).unwrap_or(false) {
        return;
    }
    let _ = RECORDING.try_with(|recording| recording.set(true));
    let trace = std::backtrace::Backtrace::force_capture().to_string();
    let mut site = format!("{size} bytes at:");
    let mut lines = trace.lines().peekable();
    let mut kept = 0;
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.starts_with("at ") {
            continue;
        }
        let named = line.contains("busbar") && !line.contains("support_lib");
        if named && kept < 16 {
            site.push_str("\n      ");
            site.push_str(line);
            if let Some(at) = lines.peek().map(|next| next.trim()) {
                if at.starts_with("at ") {
                    site.push_str(" (");
                    site.push_str(at);
                    site.push(')');
                }
            }
            kept += 1;
        }
    }
    if kept == 0 {
        // No workspace frame (a runtime's or std's own): the top of the trace instead.
        for line in trace.lines().take(24) {
            site.push_str("\n      ");
            site.push_str(line.trim());
        }
    }
    let _ = SITES.try_with(|sites| sites.borrow_mut().push(site));
    let _ = RECORDING.try_with(|recording| recording.set(false));
}

/// How many heap allocations `run` makes on the calling thread.
pub fn allocations_during<T>(run: impl FnOnce() -> T) -> (T, u64) {
    let before = ALLOCATIONS.with(std::cell::Cell::get);
    let result = run();
    let after = ALLOCATIONS.with(std::cell::Cell::get);
    (result, after.wrapping_sub(before))
}

/// How many heap allocations `run` makes on the calling thread, and the bytes they ask for (a
/// zero-filled allocation goes through the same count, so zero-filled bytes are at most these).
pub fn heap_during<T>(run: impl FnOnce() -> T) -> (T, u64, u64) {
    let bytes = ALLOCATED_BYTES.with(std::cell::Cell::get);
    let (result, calls) = allocations_during(run);
    let asked = ALLOCATED_BYTES
        .with(std::cell::Cell::get)
        .wrapping_sub(bytes);
    (result, calls, asked)
}

/// THE RELEASE PROOFS (owner's ruling on allocation, addendum): the bytes the calling thread holds
/// through this allocator now (allocated on it, less freed on it). Counted per thread, so a test reads
/// its own whether the harness runs each test in its own process or many on threads of one: a session
/// driven on the test's thread (a current-thread runtime, or polled by hand) makes and frees there.
pub fn held_bytes() -> isize {
    HELD_BYTES.with(std::cell::Cell::get)
}

struct ObservingAllocator;

#[global_allocator]
static OBSERVING_ALLOCATOR: ObservingAllocator = ObservingAllocator;

// SAFETY: every allocation is delegated unchanged to System. The observer reads live allocated
// bytes immediately before the matching System deallocation, on the observing test's thread.
unsafe impl std::alloc::GlobalAlloc for ObservingAllocator {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        if RECORDING.try_with(std::cell::Cell::get).unwrap_or(false) {
            // The site recorder's own allocation: delegated, neither counted nor recorded.
            // SAFETY: the caller supplied GlobalAlloc's layout.
            let pointer = unsafe { std::alloc::GlobalAlloc::alloc(&std::alloc::System, layout) };
            if !pointer.is_null() {
                let size = isize::try_from(layout.size()).unwrap_or(isize::MAX);
                let _ = HELD_BYTES.try_with(|held| held.set(held.get().wrapping_add(size)));
            }
            return pointer;
        }
        record_site(layout.size());
        let _ = ALLOCATIONS.try_with(|count| count.set(count.get().wrapping_add(1)));
        let _ = ALLOCATED_BYTES.try_with(|bytes| {
            bytes.set(
                bytes
                    .get()
                    .wrapping_add(u64::try_from(layout.size()).unwrap_or(u64::MAX)),
            );
        });
        // SAFETY: the caller supplied GlobalAlloc's layout.
        let pointer = unsafe { std::alloc::GlobalAlloc::alloc(&std::alloc::System, layout) };
        if !pointer.is_null() {
            let size = isize::try_from(layout.size()).unwrap_or(isize::MAX);
            let _ = HELD_BYTES.try_with(|held| held.set(held.get().wrapping_add(size)));
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: std::alloc::Layout) {
        let _ = WIPE_WATCH.try_with(|watch| {
            let mut state = watch.get();
            if state.pointer == pointer as usize || state.second == pointer as usize {
                let len = if state.pointer == pointer as usize {
                    state.len
                } else {
                    state.second_len
                };
                // SAFETY: the owner supplied this allocation's initialized prefix, and this
                // deallocation pointer still owns the live allocation until System receives it.
                let wiped = len <= layout.size()
                    && unsafe { std::slice::from_raw_parts(pointer, len) }
                        .iter()
                        .all(|byte| *byte == 0);
                if state.pointer == pointer as usize {
                    state.first_result = Some(wiped);
                    state.pointer = 0;
                }
                if state.second == pointer as usize {
                    state.second_result = Some(wiped);
                    state.second = 0;
                    state.second_len = 0;
                }
                watch.set(state);
            }
        });
        let size = isize::try_from(layout.size()).unwrap_or(isize::MAX);
        let _ = HELD_BYTES.try_with(|held| held.set(held.get().wrapping_sub(size)));
        // SAFETY: the caller returned the allocation and original layout to its allocator.
        unsafe { std::alloc::GlobalAlloc::dealloc(&std::alloc::System, pointer, layout) };
    }
}

/// Observe real destruction of an owner's initialized buffer and any explicitly lent encode copy.
pub fn observe_wipe<T>(
    pointer: *const u8,
    len: usize,
    run: impl FnOnce() -> T,
) -> (T, Option<bool>, Option<bool>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            WIPE_WATCH.with(|watch| watch.set(WipeWatch::default()));
        }
    }
    WIPE_WATCH.with(|watch| {
        watch.set(WipeWatch {
            pointer: pointer as usize,
            len,
            ..WipeWatch::default()
        })
    });
    let _reset = Reset;
    let result = run();
    let state = WIPE_WATCH.with(std::cell::Cell::get);
    (result, state.first_result, state.second_result)
}
