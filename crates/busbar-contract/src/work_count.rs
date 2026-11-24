// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-request work counters for the CI work-budget gate (`perf/work-budget.toml`).
//!
//! A deterministic count of work, not a timing. The host bumps one counter at each boundary it
//! owns: [`Work::Crossing`] where the loader calls into a plugin, [`Work::StoreRoundTrip`] where
//! the loader submits one request to the store plugin, [`Work::SharedLock`] where the host takes a lock
//! (or a shared queue slot) that every core contends for. The heap allocations are read from the test binary's own
//! `#[global_allocator]` (a `stats_alloc::StatsAlloc` over jemalloc), which it names through
//! [`count_allocations_through`].
//!
//! Test support only: the counters and `Tally` exist only when this crate is built
//! with `test-support`, which only `[dev-dependencies]` enable and no shipping build does. [`Work`]
//! and [`tally`] stay in every build so the host's boundaries can name the work they do; without
//! the feature [`tally`] is an empty inline function.

#[cfg(feature = "test-support")]
use std::sync::atomic::{AtomicU64, Ordering};

/// One kind of counted work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// One call from the loader into a plugin (the loader boundary).
    Crossing,
    /// The same crossing, tallied by the kind of the plugin called: the number is the kind's
    /// `KindCode` (1 to 7, `abi::mechanism`); any other number is tallied as unknown.
    CrossingOf(u32),
    /// One request submitted to the store plugin and answered.
    StoreRoundTrip,
    /// One reading taken by the host clock (`crate::clock::HostClock`).
    ClockRead,
    /// One take of a lock, or one pop or push of a queue, shared by every core of the process (one
    /// per process or one per node, not one per unit): contention on the request path.
    SharedLock,
}

#[cfg(feature = "test-support")]
static CROSSINGS: AtomicU64 = AtomicU64::new(0);
/// Slots of the per-kind crossing tally: slot 0 is "unknown", slot n is the kind with code n.
#[cfg(feature = "test-support")]
pub const KIND_SLOTS: usize = 8;
#[cfg(feature = "test-support")]
static CROSSINGS_OF: [AtomicU64; KIND_SLOTS] = [const { AtomicU64::new(0) }; KIND_SLOTS];
#[cfg(feature = "test-support")]
static STORE_ROUND_TRIPS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static CLOCK_READS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static SHARED_LOCKS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static ALLOCATION_SOURCE: std::sync::OnceLock<fn() -> u64> = std::sync::OnceLock::new();

/// Name how to read the heap-allocation count of this test binary's global allocator (allocations plus
/// reallocations, process-wide). The first call wins; until one is made `Tally::allocations` reads 0.
#[cfg(feature = "test-support")]
pub fn count_allocations_through(read: fn() -> u64) {
    let _ = ALLOCATION_SOURCE.set(read);
}

/// Count one unit of `work`. A no-op unless built with `test-support`.
#[inline]
pub fn tally(work: Work) {
    #[cfg(feature = "test-support")]
    {
        if matches!(
            work,
            Work::Crossing | Work::CrossingOf(_) | Work::StoreRoundTrip
        ) {
            if let Some(section) = QUIET.with(std::cell::Cell::get) {
                breach(section, work);
            }
        }
        let counter = match work {
            Work::Crossing => &CROSSINGS,
            Work::CrossingOf(code) => {
                let slot =
                    crate::abi::mechanism::KindCode::from_raw(code).map_or(0, |k| k as usize);
                &CROSSINGS_OF[slot]
            }
            Work::StoreRoundTrip => &STORE_ROUND_TRIPS,
            Work::ClockRead => &CLOCK_READS,
            Work::SharedLock => &SHARED_LOCKS,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
    #[cfg(not(feature = "test-support"))]
    let _ = work;
}

/// Every counter's value at one moment, process-wide.
#[cfg(feature = "test-support")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// Heap allocations (`alloc`, `alloc_zeroed`, `realloc`) by the reader [`count_allocations_through`] names.
    pub allocations: u64,
    /// Calls from the loader into a plugin.
    pub crossings: u64,
    /// Calls into a plugin by kind: slot 0 unknown, slot n the kind with code n.
    pub crossings_of: [u64; KIND_SLOTS],
    /// Store requests submitted and answered.
    pub store_round_trips: u64,
    /// Clock reads by connector drives.
    pub clock_reads: u64,
    /// Takes of process-wide (cross-core) locks and pops and pushes of shared queues.
    pub shared_locks: u64,
}

#[cfg(feature = "test-support")]
impl Tally {
    /// The counters now.
    pub fn now() -> Self {
        Self {
            allocations: ALLOCATION_SOURCE.get().map_or(0, |read| read()),
            crossings: CROSSINGS.load(Ordering::Relaxed),
            crossings_of: std::array::from_fn(|at| CROSSINGS_OF[at].load(Ordering::Relaxed)),
            store_round_trips: STORE_ROUND_TRIPS.load(Ordering::Relaxed),
            clock_reads: CLOCK_READS.load(Ordering::Relaxed),
            shared_locks: SHARED_LOCKS.load(Ordering::Relaxed),
        }
    }

    /// The work done between `earlier` and `self`.
    pub fn since(self, earlier: Self) -> Self {
        Self {
            allocations: self.allocations.wrapping_sub(earlier.allocations),
            crossings: self.crossings.wrapping_sub(earlier.crossings),
            crossings_of: std::array::from_fn(|at| {
                self.crossings_of[at].wrapping_sub(earlier.crossings_of[at])
            }),
            store_round_trips: self
                .store_round_trips
                .wrapping_sub(earlier.store_round_trips),
            clock_reads: self.clock_reads.wrapping_sub(earlier.clock_reads),
            shared_locks: self.shared_locks.wrapping_sub(earlier.shared_locks),
        }
    }
}

/// A host section that must neither call into a plugin nor wait for the store, held open by a
/// [`Quiet`] for its whole length: the admission gate's exclusive section (a publication), during
/// which every admission on every core waits.
///
/// Test support: while a section is open on this thread, a plugin crossing ([`Work::Crossing`],
/// [`Work::CrossingOf`]) or a store round trip ([`Work::StoreRoundTrip`]) tallied on this thread
/// is recorded ([`quiet_breaches`]) and panics, naming the section. Without `test-support` the
/// guard is empty and costs nothing.
#[must_use = "the section is quiet only while the guard is held"]
#[derive(Debug)]
pub struct Quiet {
    #[cfg(feature = "test-support")]
    previous: Option<&'static str>,
}

#[cfg(feature = "test-support")]
std::thread_local! {
    static QUIET: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}
#[cfg(feature = "test-support")]
static QUIET_OPENED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static QUIET_BREACHES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Open the quiet section `section` on this thread until the returned guard drops.
#[inline]
pub fn quiet(section: &'static str) -> Quiet {
    #[cfg(feature = "test-support")]
    {
        QUIET_OPENED.fetch_add(1, Ordering::Relaxed);
        Quiet {
            previous: QUIET.with(|open| open.replace(Some(section))),
        }
    }
    #[cfg(not(feature = "test-support"))]
    {
        let _ = section;
        Quiet {}
    }
}

#[cfg(feature = "test-support")]
impl Drop for Quiet {
    fn drop(&mut self) {
        QUIET.with(|open| open.set(self.previous));
    }
}

#[cfg(feature = "test-support")]
#[cold]
fn breach(section: &'static str, work: Work) -> ! {
    let what = format!("{work:?} inside the quiet section `{section}`");
    QUIET_BREACHES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(what.clone());
    panic!(
        "{what}: this section holds every admission on every core, so it must not call a plugin \
         or wait for the store"
    );
}

/// How many quiet sections this process has opened, on any thread.
#[cfg(feature = "test-support")]
pub fn quiet_sections() -> u64 {
    QUIET_OPENED.load(Ordering::Relaxed)
}

/// Every plugin crossing or store round trip this process tallied inside a quiet section.
#[cfg(feature = "test-support")]
pub fn quiet_breaches() -> Vec<String> {
    QUIET_BREACHES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}
