// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's clock, the one thing the engine asks for time (GROUP-time 3.2).
//!
//! A [`Reading`] is taken once, where a wake enters our code, and passed down as a value. A
//! [`Deadline`] is an absolute point on the monotonic clock, made once from a reading. Waits are
//! absolute: [`until`] races work against a deadline, [`HostClock::block_until`] blocks a thread
//! until a deadline. The blocking wait returns its wake reading; `until` returns a wake reading
//! with completed work or [`Expired`] when the timer wins. Behind
//! [`HostClock`] sits the engine's one reader of the operating-system clock, [`os`].
//!
//! HOLD (owner, 18 Nov): the design puts that reader in `busbar_plugin_sdk::host_side::clock` so the
//! plugins' host table shares its origin; the plugin boundary is frozen, so it lives here until the
//! hold lifts, and the host table keeps its own origin meanwhile.
//!
//! It lives in the contract, not in `busbar-ports`, because the egress unit (`busbar-kernel-egress`)
//! holds it and the shipping-edge policy (`ci/deny/default.toml`) does not let that crate depend on
//! `busbar-ports` (GROUP-time open question 1, the design's answer for "no").
//!
//! `HostClock` is one concrete type with two modes: the system clock, and (tests only) a manual
//! clock the test advances.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use crate::work_count::{self, Work};

/// A reading of the kernel's one clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// Nanoseconds since the Unix epoch.
    pub wall_ns: u64,
    /// Nanoseconds since the clock's fixed origin.
    pub mono_ns: u64,
}

pub(crate) mod os {
    //! The engine's one reader of the operating-system clock (GROUP-time 3.2 `host_side::clock`,
    //! held here while the plugin boundary is frozen).

    use std::sync::OnceLock;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    static ORIGIN: OnceLock<Instant> = OnceLock::new();

    /// The monotonic origin, fixed by the process's first reading.
    pub(crate) fn origin() -> Instant {
        *ORIGIN.get_or_init(Instant::now)
    }

    /// Monotonic nanoseconds since [`origin`]: the clock every deadline is stated in.
    pub(crate) fn mono() -> u64 {
        since(origin(), Instant::now())
    }

    /// The reading `now` is on the clock whose origin is `origin`. Never 0: a 0 never stands for a
    /// time (`Caller::reading`), and the process's first reading, taken in the tick that fixes the
    /// origin, is 0 nanoseconds on a host whose clock is coarser than one (macOS arm64). A reading
    /// at the origin is the clock's smallest time, 1; every later reading is unchanged.
    pub(crate) fn since(origin: Instant, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(origin).as_nanos())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    /// UTC nanoseconds since the Unix epoch (`0` before it).
    pub(crate) fn wall() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
            })
    }

    /// Both clocks at one instant, as `(mono_ns, wall_ns)`.
    pub(crate) fn read() -> (u64, u64) {
        (mono(), wall())
    }
}

/// An absolute point on the host's monotonic clock, in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deadline(u64);

impl Deadline {
    /// A deadline that never arrives.
    pub const NEVER: Deadline = Deadline(u64::MAX);
    /// A deadline that has always passed: a wait on it does not block.
    pub const PAST: Deadline = Deadline(0);

    /// The deadline at `mono_ns` on the host's monotonic clock.
    #[must_use]
    pub const fn at(mono_ns: u64) -> Deadline {
        Deadline(mono_ns)
    }

    /// `wait` after `from`, saturating. The one place a deadline is made.
    #[must_use]
    pub fn after(from: Reading, wait: Duration) -> Deadline {
        let wait = u64::try_from(wait.as_nanos()).unwrap_or(u64::MAX);
        Deadline(from.mono_ns.saturating_add(wait))
    }

    /// The deadline in monotonic nanoseconds.
    #[must_use]
    pub const fn mono_ns(self) -> u64 {
        self.0
    }

    /// Whether the deadline had passed at `at`. Reads nothing.
    #[must_use]
    pub const fn passed(self, at: Reading) -> bool {
        self.0 != Self::NEVER.0 && at.mono_ns >= self.0
    }

    /// What is left of it at `at` (zero once passed). `NEVER` always allows a full
    /// clock-range wait. Reads nothing.
    #[must_use]
    pub fn left(self, at: Reading) -> Duration {
        if self == Self::NEVER {
            Duration::from_nanos(u64::MAX)
        } else {
            Duration::from_nanos(self.0.saturating_sub(at.mono_ns))
        }
    }
}

/// A boxed sleep: completes when its deadline arrives.
pub type Sleep = Pin<Box<dyn Future<Output = ()> + Send>>;
/// How the composition root sleeps until an `Instant` (tokio's `sleep_until`).
pub type SleepFn = fn(Instant) -> Sleep;

/// The host's clock. A concrete type, cheap to clone. Every holder names its handle `clock`.
#[derive(Clone)]
pub struct HostClock {
    mode: Mode,
}

#[derive(Clone)]
enum Mode {
    /// The real clock: the operating system's, through `host_side::clock`.
    System(SleepFn),
    /// A clock the test drives.
    #[cfg(any(test, feature = "test-support"))]
    Manual(Manual),
}

impl core::fmt::Debug for HostClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.mode {
            Mode::System(_) => f.write_str("HostClock(system)"),
            #[cfg(any(test, feature = "test-support"))]
            Mode::Manual(_) => f.write_str("HostClock(manual)"),
        }
    }
}

impl HostClock {
    /// The real clock. Built once, by the composition root.
    #[must_use]
    pub fn system(sleep: SleepFn) -> HostClock {
        HostClock {
            mode: Mode::System(sleep),
        }
    }

    /// The one reading of an operation that starts now.
    #[must_use]
    pub fn now(&self) -> Reading {
        match &self.mode {
            Mode::System(_) => system_now(),
            #[cfg(any(test, feature = "test-support"))]
            Mode::Manual(manual) => manual.read(),
        }
    }

    /// A sleep that completes when the monotonic clock reaches `at`. `NEVER` never completes
    /// and arms no timer.
    #[must_use]
    pub fn sleep_until(&self, at: Deadline) -> Sleep {
        if at == Deadline::NEVER {
            return Box::pin(std::future::pending());
        }
        match &self.mode {
            Mode::System(sleep) => sleep(self.instant(at)),
            #[cfg(any(test, feature = "test-support"))]
            Mode::Manual(manual) => manual.sleep_until(at.mono_ns()),
        }
    }

    /// Blocks this thread in `wait` until `wait` yields a value or the clock reaches `at`.
    /// `from` is the caller's reading of the wake it is in: the remaining time is `at.left(from)`,
    /// so nothing is read before blocking. `wait(left)` performs one bounded blocking wait (a
    /// channel receive, a condvar wait, a thread sleep) and answers `Some` when its own event woke
    /// it. With a deadline already passed at `from`, `wait` is called once with a zero duration.
    /// With `NEVER`, only an event ends the wait.
    /// Takes one reading, as the wait ends, and hands it back: the next wake's reading.
    pub fn block_until<T>(
        &self,
        from: Reading,
        at: Deadline,
        mut wait: impl FnMut(Duration) -> Option<T>,
    ) -> Blocked<T> {
        match &self.mode {
            Mode::System(_) => {
                let mut r = from;
                loop {
                    let woke = wait(at.left(r));
                    r = system_now();
                    match woke {
                        Some(value) => return Blocked::Woke(value, r),
                        None if at.passed(r) => return Blocked::Due(r),
                        // The operating system ended the wait early: wait again for what is left.
                        None => {}
                    }
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            Mode::Manual(manual) if at == Deadline::NEVER => loop {
                if let Some(value) = wait(at.left(from)) {
                    return Blocked::Woke(value, manual.read());
                }
            },
            #[cfg(any(test, feature = "test-support"))]
            Mode::Manual(manual) => match wait(Duration::ZERO) {
                Some(value) => Blocked::Woke(value, manual.read()),
                None => {
                    manual.reach(at.mono_ns());
                    Blocked::Due(manual.read())
                }
            },
        }
    }

    /// `block_until` with a plain thread sleep.
    pub fn park_until(&self, from: Reading, at: Deadline) -> Reading {
        self.block_until(from, at, |left| {
            std::thread::sleep(left);
            None::<()>
        })
        .at()
    }

    /// The `Instant` a deadline names, for libraries that take one (arithmetic on
    /// `os::origin()`; reads nothing).
    #[must_use]
    pub fn instant(&self, at: Deadline) -> Instant {
        crate::mono_instant::instant_at(at.mono_ns())
    }
}

/// How a blocking wait ended.
#[derive(Debug)]
pub enum Blocked<T> {
    /// `wait` yielded `T`; the reading taken as it did.
    Woke(T, Reading),
    /// The clock reached the deadline; the reading that showed it (`mono_ns >= at`).
    Due(Reading),
}

impl<T> Blocked<T> {
    /// The reading the wait handed back.
    pub fn at(&self) -> Reading {
        match self {
            Blocked::Woke(_, at) | Blocked::Due(at) => *at,
        }
    }
}

/// The system reading, without a handle: for the one place that cannot be handed a clock (a
/// `Framing` driven with no reading lent, section 3.3 shape E). `HostClock::now` calls it in
/// system mode, so it is tallied like every other reading.
#[must_use]
pub fn system_now() -> Reading {
    work_count::tally(Work::ClockRead);
    let (mono_ns, wall_ns) = os::read();
    Reading { wall_ns, mono_ns }
}

/// Work that finished before its deadline, with the reading of the wake that finished it.
#[derive(Debug)]
pub struct Wake<T> {
    /// What the work answered.
    pub value: T,
    /// The reading of the wake that finished it.
    pub at: Reading,
}

/// The deadline arrived first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expired;

/// Run `work`, giving up when `deadline` arrives. The deadline is polled first, so an expired
/// deadline wins even when the work is also ready, and the work is not polled again after it.
pub async fn until<T>(
    clock: &HostClock,
    deadline: Deadline,
    work: impl Future<Output = T>,
) -> Result<Wake<T>, Expired> {
    let mut sleep = clock.sleep_until(deadline);
    let mut work = std::pin::pin!(work);
    let done = std::future::poll_fn(|cx| {
        if sleep.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        work.as_mut().poll(cx).map(Some)
    })
    .await;
    match done {
        Some(value) => Ok(Wake {
            value,
            at: clock.now(),
        }),
        None => Err(Expired),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use manual::Manual;

#[cfg(any(test, feature = "test-support"))]
mod manual {
    use std::collections::BTreeMap;
    use std::marker::PhantomPinned;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use super::{HostClock, Mode, Reading, Sleep};

    impl HostClock {
        /// A clock the test drives. Starts at `start`.
        #[must_use]
        pub fn manual(start: Reading) -> (HostClock, Manual) {
            let manual = Manual {
                state: Arc::new(Mutex::new(State {
                    mono_ns: start.mono_ns,
                    wall_ns: start.wall_ns,
                    reads: 0,
                    sleepers: BTreeMap::new(),
                })),
            };
            (
                HostClock {
                    mode: Mode::Manual(manual.clone()),
                },
                manual,
            )
        }
    }

    /// The test's handle on a manual clock.
    #[derive(Clone)]
    pub struct Manual {
        state: Arc<Mutex<State>>,
    }

    impl core::fmt::Debug for Manual {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("Manual")
        }
    }

    struct State {
        mono_ns: u64,
        wall_ns: u64,
        reads: u64,
        /// One current waker per (deadline, pinned sleep address).
        sleepers: BTreeMap<(u64, usize), Waker>,
    }

    impl Manual {
        fn lock(&self) -> MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        pub(super) fn sleep_until(&self, at: u64) -> Sleep {
            Box::pin(ManualSleep {
                manual: self.clone(),
                at,
                _pin: PhantomPinned,
            })
        }

        /// Move both clocks forward and wake every sleep whose deadline is now reached.
        pub fn advance(&self, by: Duration) {
            let by = u64::try_from(by.as_nanos()).unwrap_or(u64::MAX);
            let woken = {
                let mut st = self.lock();
                st.mono_ns = st.mono_ns.saturating_add(by);
                st.wall_ns = st.wall_ns.saturating_add(by);
                st.due()
            };
            woken.into_iter().for_each(Waker::wake);
        }

        /// Step the wall clock alone (a clock adjustment).
        pub fn set_wall(&self, wall_ns: u64) {
            self.lock().wall_ns = wall_ns;
        }

        /// How many readings (`now`, and the readings `block_until` and `until` hand back) were taken.
        #[must_use]
        pub fn reads(&self) -> u64 {
            self.lock().reads
        }

        /// One reading: the test's time, counted.
        pub(super) fn read(&self) -> Reading {
            let mut st = self.lock();
            st.reads += 1;
            Reading {
                wall_ns: st.wall_ns,
                mono_ns: st.mono_ns,
            }
        }

        /// A blocking wait that yielded nothing: time jumps to `at` (never backwards).
        pub(super) fn reach(&self, at: u64) {
            let woken = {
                let mut st = self.lock();
                if st.mono_ns < at {
                    let by = at - st.mono_ns;
                    st.mono_ns = at;
                    st.wall_ns = st.wall_ns.saturating_add(by);
                }
                st.due()
            };
            woken.into_iter().for_each(Waker::wake);
        }
    }

    impl State {
        /// Takes the wakers of every sleep the time has reached.
        fn due(&mut self) -> Vec<Waker> {
            self.sleepers
                .extract_if(..=(self.mono_ns, usize::MAX), |_, _| true)
                .map(|(_, waker)| waker)
                .collect()
        }
    }

    /// A sleep on the manual clock: done once the test's time reaches `at`.
    struct ManualSleep {
        manual: Manual,
        at: u64,
        // The registration uses the address from the first poll until drop.
        _pin: PhantomPinned,
    }

    impl ManualSleep {
        fn key(&self) -> (u64, usize) {
            (self.at, std::ptr::from_ref(self).addr())
        }
    }

    impl core::future::Future for ManualSleep {
        type Output = ();

        fn poll(self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let waker = cx.waker().clone();
            let previous = {
                let mut st = self.manual.lock();
                if self.at <= st.mono_ns {
                    return Poll::Ready(());
                }
                st.sleepers.insert(self.key(), waker)
            };
            drop(previous);
            Poll::Pending
        }
    }

    impl Drop for ManualSleep {
        fn drop(&mut self) {
            let removed = self.manual.lock().sleepers.remove(&self.key());
            drop(removed);
        }
    }
}

#[cfg(test)]
mod tests;
