// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-request work counters for the CI work-budget gate (`perf/work-budget.toml`).
//!
//! A deterministic count of work, not a timing. The host bumps one counter at each boundary it
//! owns: [`Work::Crossing`] where the loader calls into a plugin, [`Work::StoreRoundTrip`] (and, for a commit,
//! also [`Work::StoreCommit`], read by [`store_commits`]) where the loader submits one request to
//! the store plugin, [`Work::SharedLock`] where the host takes a lock
//! (or a shared queue slot) that every core contends for. The heap allocations are read from the test binary's own
//! `#[global_allocator]` (a `stats_alloc::StatsAlloc` over jemalloc), which it names through
//! [`count_allocations_through`].
//!
//! Test support only: the counters and `Tally` exist only when this crate is built
//! with `test-support`, which only `[dev-dependencies]` enable and no shipping build does. [`Work`]
//! and [`tally`] stay in every build so the host's boundaries can name the work they do; without
//! the feature [`tally`] is an empty inline function.
//!
//! [`Counted`], the visit-counting ordered map or set, is defined here too: it moved out of the old
//! plugin interface folder `abi/`, whose `abi::sdk::expiry` path only re-exports it until `abi/` is
//! deleted.

mod counted;

pub use counted::Counted;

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
    /// One of those store requests that was a commit (`Op::Commit`), answered. Every commit is also
    /// counted as a [`Work::StoreRoundTrip`]; this kind tells commits from reads and scans.
    StoreCommit,
    /// One reading taken by the host clock (`crate::clock::HostClock`).
    ClockRead,
    /// One take of a lock, or one pop or push of a queue, shared by every core of the process (one
    /// per process or one per node, not one per unit): contention on the request path.
    SharedLock,
    /// One plane answer judged by the loader's plane adapter (each answer that crossed back from a plane).
    PlaneAnswer,
    /// One pass over the records of a plane answer by the host (the envelope check, a decode walk, a
    /// preparation check): the work-budget gate holds it to one per [`Work::PlaneAnswer`].
    PlaneAnswerWalk,
    /// One TCP connect begun toward an upstream (every native dial and fallback goes through
    /// one `socket::connect`): a request that reuses a live connection counts none.
    UpstreamConnect,
    /// One task spawned for a request on the request path (XRAY principle 7: a request never hops
    /// tasks; 1.5.5 spawned one task per connection and none per request).
    TaskSpawn,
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
static STORE_COMMITS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static CLOCK_READS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static SHARED_LOCKS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static PLANE_ANSWERS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static PLANE_ANSWER_WALKS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static UPSTREAM_CONNECTS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static TASK_SPAWNS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "test-support")]
static ALLOCATION_SOURCE: std::sync::OnceLock<fn() -> u64> = std::sync::OnceLock::new();

/// Name how to read the heap-allocation count of this test binary's global allocator (allocations plus
/// reallocations, process-wide). The first call wins; until one is made `Tally::allocations` reads 0.
#[cfg(feature = "test-support")]
pub fn count_allocations_through(read: fn() -> u64) {
    let _ = ALLOCATION_SOURCE.set(read);
}

/// Count one unit of `work`. A no-op unless built with `test-support`.
///
/// Work done while [`upkeep`] is polled (on this thread, or on a lane its [`Attribution`] was
/// carried to) is the process's own upkeep, not a request's: it is counted apart
/// ([`upkeep_work`]) and never in a [`Tally`].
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
        let counter = if UPKEEP.with(std::cell::Cell::get) {
            &UPKEEP_WORK
        } else {
            match work {
                Work::Crossing => &CROSSINGS,
                Work::CrossingOf(code) => {
                    let slot =
                        crate::kinds::codes::KindCode::from_raw(code).map_or(0, |k| k as usize);
                    &CROSSINGS_OF[slot]
                }
                Work::StoreRoundTrip => &STORE_ROUND_TRIPS,
                Work::StoreCommit => &STORE_COMMITS,
                Work::ClockRead => &CLOCK_READS,
                Work::SharedLock => &SHARED_LOCKS,
                Work::PlaneAnswer => &PLANE_ANSWERS,
                Work::PlaneAnswerWalk => &PLANE_ANSWER_WALKS,
                Work::UpstreamConnect => &UPSTREAM_CONNECTS,
                Work::TaskSpawn => &TASK_SPAWNS,
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
    #[cfg(not(feature = "test-support"))]
    let _ = work;
}

#[cfg(feature = "test-support")]
static UPKEEP_WORK: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "test-support")]
std::thread_local! {
    /// Set while this thread polls [`upkeep`] work (or runs a lane job carrying its [`Attribution`]).
    static UPKEEP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Every unit of work tallied as upkeep so far, process-wide, of any kind ([`upkeep`]).
#[cfg(feature = "test-support")]
pub fn upkeep_work() -> u64 {
    UPKEEP_WORK.load(Ordering::Relaxed)
}

/// Run `work` as the process's own upkeep (a pulse's settle pass, a retention sweep, a periodic
/// re-sync): the work it tallies is attributed to upkeep, not to whichever request it happens to
/// run beside on the shared runtime. Without `test-support` it is `work` itself.
pub fn upkeep<F: core::future::Future>(work: F) -> impl core::future::Future<Output = F::Output> {
    #[cfg(feature = "test-support")]
    {
        async move {
            let mut work = core::pin::pin!(work);
            core::future::poll_fn(move |cx| {
                let _upkeep = Attribution { upkeep: true }.enter();
                core::future::Future::poll(work.as_mut(), cx)
            })
            .await
        }
    }
    #[cfg(not(feature = "test-support"))]
    {
        work
    }
}

/// Whose work this thread is doing now, carried by a submitter to the lane thread that finishes
/// its call ([`Attribution::current`] on the submitting thread, [`Attribution::enter`] on the lane).
#[derive(Debug, Clone, Copy)]
pub struct Attribution {
    #[cfg(feature = "test-support")]
    upkeep: bool,
}

/// This thread does the work of the [`Attribution`] entered until it drops.
#[must_use = "the attribution holds only while the guard is held"]
#[derive(Debug)]
pub struct Attributed {
    #[cfg(feature = "test-support")]
    previous: bool,
}

impl Attribution {
    /// The attribution of the work this thread is doing now.
    #[inline]
    pub fn current() -> Self {
        Self {
            #[cfg(feature = "test-support")]
            upkeep: UPKEEP.with(std::cell::Cell::get),
        }
    }

    /// Do this attribution's work on this thread until the guard drops.
    #[inline]
    pub fn enter(self) -> Attributed {
        Attributed {
            #[cfg(feature = "test-support")]
            previous: UPKEEP.with(|on| on.replace(self.upkeep)),
        }
    }
}

#[cfg(feature = "test-support")]
impl Drop for Attributed {
    fn drop(&mut self) {
        UPKEEP.with(|on| on.set(self.previous));
    }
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
    /// Digest calls (hashes and MACs, `busbar_crypto::work`).
    pub digest_calls: u64,
    /// Bytes fed to digests and MACs.
    pub digest_bytes: u64,
    /// Plane answers judged by the loader's plane adapter.
    pub plane_answers: u64,
    /// Passes over the records of those answers.
    pub plane_answer_walks: u64,
    /// TCP connects begun toward an upstream.
    pub upstream_connects: u64,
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
            digest_calls: busbar_crypto::work::read().0,
            digest_bytes: busbar_crypto::work::read().1,
            plane_answers: PLANE_ANSWERS.load(Ordering::Relaxed),
            plane_answer_walks: PLANE_ANSWER_WALKS.load(Ordering::Relaxed),
            upstream_connects: UPSTREAM_CONNECTS.load(Ordering::Relaxed),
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
            digest_calls: self.digest_calls.wrapping_sub(earlier.digest_calls),
            digest_bytes: self.digest_bytes.wrapping_sub(earlier.digest_bytes),
            plane_answers: self.plane_answers.wrapping_sub(earlier.plane_answers),
            plane_answer_walks: self
                .plane_answer_walks
                .wrapping_sub(earlier.plane_answer_walks),
            upstream_connects: self
                .upstream_connects
                .wrapping_sub(earlier.upstream_connects),
        }
    }
}

/// Store commits submitted and answered, process-wide ([`Work::StoreCommit`]); take the difference
/// of two readings for the commits in between.
///
/// A separate reader and not a [`Tally`] field: `Tally` is built field by field outside this crate,
/// so a new field would break those builders. Every commit here is also in `Tally::store_round_trips`.
#[cfg(feature = "test-support")]
pub fn store_commits() -> u64 {
    STORE_COMMITS.load(Ordering::Relaxed)
}

/// Tasks spawned for requests on the request path so far, process-wide ([`Work::TaskSpawn`]).
#[cfg(feature = "test-support")]
pub fn task_spawns() -> u64 {
    TASK_SPAWNS.load(Ordering::Relaxed)
}

/// The store round trips noted while a watch is open ([`watch_store_trips`]): `None` = no watch.
#[cfg(feature = "test-support")]
static STORE_TRIPS_SEEN: std::sync::Mutex<Option<Vec<String>>> = std::sync::Mutex::new(None);

/// Test support (work-budget diagnosis): open (`true`) or close (`false`) the watch of store round
/// trips, returning what was noted since the last call. While the watch is open, every
/// [`note_store_trip`] records its op and the host frames that submitted it, so a round trip counted
/// where the budget allows none (before an answer) names its origin.
#[cfg(feature = "test-support")]
pub fn watch_store_trips(open: bool) -> Vec<String> {
    let mut seen = STORE_TRIPS_SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let noted = seen.take().unwrap_or_default();
    if open {
        *seen = Some(Vec::new());
    }
    noted
}

/// Where the loader counts a [`Work::StoreRoundTrip`]: `what` names the method and `detail` the
/// request. Recorded, with the host frames on the submitting stack, only while a
/// [`watch_store_trips`] watch is open; a no-op without `test-support`.
#[inline]
pub fn note_store_trip(what: &'static str, detail: &dyn core::fmt::Debug) {
    #[cfg(feature = "test-support")]
    {
        let mut seen = STORE_TRIPS_SEEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Upkeep's trips are not counted as a request's, so they are not named as one's either.
        if let Some(seen) = seen.as_mut().filter(|_| !UPKEEP.with(std::cell::Cell::get)) {
            let trace = std::backtrace::Backtrace::force_capture().to_string();
            let frames: Vec<&str> = trace
                .lines()
                .map(str::trim)
                .filter(|line| {
                    line.contains("busbar")
                        && !line.starts_with("at ")
                        && !line.contains("work_count")
                        && !line.contains("adapters::store")
                })
                .take(12)
                .collect();
            let detail: String = format!("{detail:?}").chars().take(400).collect();
            seen.push(format!(
                "{what} {detail} thread={:?} frames=[{}]",
                std::thread::current().name(),
                frames.join(" <- ")
            ));
        }
    }
    #[cfg(not(feature = "test-support"))]
    let _ = (what, detail);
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
        count_named(section);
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

/// Quiet sections opened so far, process-wide, by name: each distinct name and how often it was
/// opened (few names: a linear scan).
#[cfg(feature = "test-support")]
static QUIET_OPENED_NAMED: std::sync::Mutex<Vec<(&'static str, u64)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(feature = "test-support")]
fn count_named(section: &'static str) {
    let mut named = QUIET_OPENED_NAMED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match named.iter_mut().find(|(name, _)| *name == section) {
        Some((_, opened)) => *opened += 1,
        None => named.push((section, 1)),
    }
}

/// Quiet sections named `section` opened so far, process-wide: unlike [`quiet_sections`], a
/// section of another name (an admission's decision, say) never counts here.
#[cfg(feature = "test-support")]
pub fn quiet_sections_named(section: &str) -> u64 {
    QUIET_OPENED_NAMED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(name, _)| *name == section)
        .map_or(0, |(_, opened)| *opened)
}

/// Every plugin crossing or store round trip this process tallied inside a quiet section.
#[cfg(feature = "test-support")]
pub fn quiet_breaches() -> Vec<String> {
    QUIET_BREACHES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::{store_commits, tally, upkeep, upkeep_work, Attribution, Tally, Work};

    /// One test, not two: the counters are process-wide and tests in one binary run in parallel.
    #[test]
    fn a_store_commit_is_counted_apart_from_round_trips() {
        let commits = store_commits();
        let before = Tally::now();
        tally(Work::StoreRoundTrip);
        assert_eq!(
            store_commits(),
            commits,
            "a read round trip is not a commit"
        );
        tally(Work::StoreRoundTrip);
        tally(Work::StoreCommit);
        assert_eq!(store_commits().wrapping_sub(commits), 1);
        assert_eq!(
            Tally::now().since(before).store_round_trips,
            2,
            "the commit kind does not add to the round-trip total; the adapter bumps both"
        );

        // FLAKE-WORKBUDGET: upkeep's work is counted apart, never in a request's tally, also on
        // a lane thread its attribution was carried to; outside it, work counts as before.
        let (before, upkept) = (Tally::now(), upkeep_work());
        let carried = futures::executor::block_on(upkeep(async {
            tally(Work::StoreRoundTrip);
            tally(Work::StoreCommit);
            tally(Work::Crossing);
            Attribution::current()
        }));
        std::thread::spawn(move || {
            let _carried = carried.enter();
            tally(Work::StoreRoundTrip);
        })
        .join()
        .expect("the lane thread joins");
        assert_eq!(upkeep_work().wrapping_sub(upkept), 4);
        let counted = Tally::now().since(before);
        assert_eq!(
            (counted.store_round_trips, counted.crossings),
            (0, 0),
            "upkeep's work is not in the tally"
        );
        assert_eq!(
            store_commits(),
            commits + 1,
            "upkeep's commit is not counted"
        );
        tally(Work::StoreRoundTrip);
        assert_eq!(Tally::now().since(before).store_round_trips, 1);
    }
}
