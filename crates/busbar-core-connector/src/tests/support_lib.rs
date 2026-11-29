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
    watched: Option<busbar_ffi::test_alloc::Watched>,
    first_result: Option<bool>,
}

thread_local! {
    static WIPE_WATCH: std::cell::Cell<WipeWatch> = const { std::cell::Cell::new(WipeWatch {
        watched: None, first_result: None,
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

/// The kit's view of every allocation, through busbar-ffi's observing allocator (the one unsafe crate holds the
/// `GlobalAlloc`): the counts, the held bytes and the wipe watch.
struct Observer;

#[global_allocator]
static OBSERVING_ALLOCATOR: busbar_ffi::test_alloc::Observing<Observer> =
    busbar_ffi::test_alloc::Observing::new(Observer);

impl busbar_ffi::test_alloc::Observer for Observer {
    fn allocated(&self, _address: usize, layout: std::alloc::Layout) {
        count(layout.size());
        hold(layout.size());
    }

    fn freeing(&self, block: &busbar_ffi::test_alloc::Freeing<'_>) {
        let _ = WIPE_WATCH.try_with(|watch| {
            let mut state = watch.get();
            if let Some(watched) = state.watched {
                if watched.address() == block.address() {
                    state.first_result = Some(block.watched_is_zero(watched).unwrap_or(false));
                    state.watched = None;
                    watch.set(state);
                }
            }
        });
        let size = isize::try_from(block.layout().size()).unwrap_or(isize::MAX);
        let _ = HELD_BYTES.try_with(|held| held.set(held.get().wrapping_sub(size)));
    }

    /// Every reallocation is an allocation, a copy and a free, as `GlobalAlloc`'s own `realloc` makes it: counted,
    /// and its old block seen by the wipe watch.
    fn sees_reallocation(&self, _address: usize) -> bool {
        true
    }

    /// The new block of a reallocation, counted as the allocation `GlobalAlloc`'s own `realloc` makes (its old block
    /// went through `freeing`).
    fn reallocated(&self, _old: usize, new: usize, _layout: std::alloc::Layout, new_size: usize) {
        count(new_size);
        if new != 0 {
            hold(new_size);
        }
    }
}

/// One counted allocation of `size` bytes on this thread (the site recorder's own allocation is neither counted
/// nor recorded).
fn count(size: usize) {
    if !RECORDING.try_with(std::cell::Cell::get).unwrap_or(false) {
        record_site(size);
        let _ = ALLOCATIONS.try_with(|count| count.set(count.get().wrapping_add(1)));
        let _ = ALLOCATED_BYTES.try_with(|bytes| {
            bytes.set(
                bytes
                    .get()
                    .wrapping_add(u64::try_from(size).unwrap_or(u64::MAX)),
            );
        });
    }
}

/// `size` more bytes held by this thread.
fn hold(size: usize) {
    let size = isize::try_from(size).unwrap_or(isize::MAX);
    let _ = HELD_BYTES.try_with(|held| held.set(held.get().wrapping_add(size)));
}

/// Observe real destruction of an owner's initialized buffer and any explicitly lent encode copy.
pub fn observe_wipe<T>(
    watched: busbar_ffi::test_alloc::Watched,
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
            watched: Some(watched),
            ..WipeWatch::default()
        })
    });
    let _reset = Reset;
    let result = run();
    let state = WIPE_WATCH.with(std::cell::Cell::get);
    // No encode copy is lent to a watch here: the second result is always None.
    (result, state.first_result, None)
}
