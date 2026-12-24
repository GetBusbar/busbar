// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE POWER-ON SELF-TEST BESIDE THE START (#172, option A of 20 Nov, SPEED-BOOT).
//!
//! [`start`] runs [`crate::self_test`] on its own thread, so the work of a start that touches no
//! crypto (reading files, parsing configuration, building runtimes) overlaps the backend's DRBG
//! seeding. Every facade call that reaches the backend first passes [`gate`]: while a started
//! self-test has no verdict the call waits for it; a pass lets every later call through at the cost
//! of one atomic load; a failure never lets a call through, and hands the error to the failure path
//! the starter named (the binary's boot refusal), which does not return. [`passed`] is the
//! starter's own join. A process that never calls [`start`] runs the self-test itself, as before,
//! and its gate is always open.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;

use crate::Error;

type Check = fn() -> Result<(), Error>;

/// A started self-test whose verdict nobody has taken yet.
enum Run {
    /// On its own thread.
    Thread(JoinHandle<Result<(), Error>>),
    /// No thread could be spawned: it ran on the starter's, with this verdict.
    Here(Result<(), Error>),
}

/// One process's power-on state (the static below; a test makes its own).
pub(crate) struct PowerOn {
    /// Calls may pass without waiting: no self-test was started, or the started one passed.
    open: AtomicBool,
    started: AtomicBool,
    /// Held from before the gate closes until the started self-test is here to be waited for, so a
    /// call that meets the closed gate always finds it.
    run: Mutex<Option<Run>>,
    verdict: OnceLock<Result<(), Error>>,
    failure: OnceLock<fn(Error) -> !>,
}

static PROCESS: PowerOn = PowerOn::new();

thread_local! {
    /// The self-test's own thread: its calls through the facade are the test, never held by it.
    static TESTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `check` as the self-test: this thread's own crypto calls pass the gate until it returns, or
/// its first would wait for the verdict it is there to make.
fn as_the_test(check: Check) -> Result<(), Error> {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            TESTING.set(self.0);
        }
    }
    let _restore = Restore(TESTING.replace(true));
    check()
}

/// Start the power-on self-test on its own thread. `on_failure` receives a failed verdict wherever a
/// crypto call first meets it, and must not return (the binary's boot refusal). The first call
/// starts; a later one changes nothing.
pub fn start(on_failure: fn(Error) -> !) {
    PROCESS.start_with(crate::self_test, on_failure);
}

/// Join the started self-test: its verdict, waited for. With no self-test started it runs here.
pub fn passed() -> Result<(), Error> {
    PROCESS.verdict()
}

/// Hold this crypto call until the power-on self-test has passed.
#[inline]
pub(crate) fn gate() {
    PROCESS.gate();
}

impl PowerOn {
    pub(crate) const fn new() -> Self {
        Self {
            open: AtomicBool::new(true),
            started: AtomicBool::new(false),
            run: Mutex::new(None),
            verdict: OnceLock::new(),
            failure: OnceLock::new(),
        }
    }

    pub(crate) fn start_with(&self, check: Check, on_failure: fn(Error) -> !) {
        self.start_on(check, on_failure, |check| {
            std::thread::Builder::new()
                .name("busbar-self-test".into())
                .spawn(move || as_the_test(check))
        });
    }

    /// [`Self::start_with`] on the thread `spawn` makes. With no thread the self-test runs here,
    /// before this returns; a call on another thread waits for it either way.
    fn start_on(
        &self,
        check: Check,
        on_failure: fn(Error) -> !,
        spawn: impl FnOnce(Check) -> std::io::Result<JoinHandle<Result<(), Error>>>,
    ) {
        let mut run = self.run.lock().unwrap_or_else(PoisonError::into_inner);
        // Under the lock, so a second starter returns only once the gate is closed.
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.failure.set(on_failure);
        self.open.store(false, Ordering::Release);
        let spawned = spawn(check);
        let here = spawned.is_err();
        *run = Some(spawned.map_or_else(|_| Run::Here(as_the_test(check)), Run::Thread));
        drop(run);
        if here {
            let _ = self.verdict();
        }
    }

    pub(crate) fn verdict(&self) -> Result<(), Error> {
        *self.verdict.get_or_init(|| {
            let run = self
                .run
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let verdict = match run {
                Some(Run::Thread(handle)) => handle.join().unwrap_or(Err(Error::SelfTest(
                    "the self-test thread ended without a verdict",
                ))),
                Some(Run::Here(verdict)) => verdict,
                // Not started. A start meanwhile closes the gate, which must not hold this test.
                None => as_the_test(crate::self_test),
            };
            if verdict.is_ok() {
                self.open.store(true, Ordering::Release);
            }
            verdict
        })
    }

    #[inline]
    pub(crate) fn gate(&self) {
        if !self.open.load(Ordering::Acquire) {
            self.wait();
        }
    }

    #[cold]
    #[inline(never)]
    fn wait(&self) {
        if TESTING.with(std::cell::Cell::get) {
            return;
        }
        if let Err(error) = self.verdict() {
            match self.failure.get() {
                Some(fail) => fail(error),
                // Unreachable: a self-test is only ever started with its failure path.
                None => std::process::abort(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Condvar};
    use std::time::Duration;

    static RELEASE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
    static GATED_INSIDE: AtomicUsize = AtomicUsize::new(0);

    fn released_check() -> Result<(), Error> {
        let (lock, cvar) = &RELEASE;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
        Ok(())
    }

    fn failing_check() -> Result<(), Error> {
        Err(Error::SelfTest("the test's own failure"))
    }

    fn panic_on_failure(error: Error) -> ! {
        panic!("refused: {error}")
    }

    #[test]
    fn a_call_waits_for_the_started_self_test_and_passes_after_its_pass() {
        let state: &'static PowerOn = Box::leak(Box::new(PowerOn::new()));
        state.start_with(released_check, panic_on_failure);
        let through = Arc::new(AtomicBool::new(false));
        let call = {
            let through = Arc::clone(&through);
            std::thread::spawn(move || {
                state.gate();
                through.store(true, Ordering::Release);
            })
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !through.load(Ordering::Acquire),
            "a crypto call went through before the self-test had a verdict"
        );
        {
            let (lock, cvar) = &RELEASE;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        call.join().unwrap();
        assert!(through.load(Ordering::Acquire));
        assert_eq!(state.verdict(), Ok(()));
        state.gate();
    }

    #[test]
    fn a_failed_self_test_lets_no_call_through_and_refuses() {
        let state: &'static PowerOn = Box::leak(Box::new(PowerOn::new()));
        state.start_with(failing_check, panic_on_failure);
        let call = std::thread::spawn(move || state.gate());
        let refusal = call
            .join()
            .expect_err("a call went through a failed self-test");
        let text = refusal
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(
            text.contains("the test's own failure"),
            "the failure path got {text:?}"
        );
        assert_eq!(
            state.verdict(),
            Err(Error::SelfTest("the test's own failure"))
        );
        assert!(!state.open.load(Ordering::Acquire));
    }

    fn check_that_calls_the_gate() -> Result<(), Error> {
        PROCESS_UNDER_TEST.get().expect("set before start").gate();
        GATED_INSIDE.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    static PROCESS_UNDER_TEST: OnceLock<&'static PowerOn> = OnceLock::new();

    #[test]
    fn the_self_test_thread_is_never_held_by_its_own_gate() {
        let state: &'static PowerOn = Box::leak(Box::new(PowerOn::new()));
        let _ = PROCESS_UNDER_TEST.set(state);
        state.start_with(check_that_calls_the_gate, panic_on_failure);
        assert_eq!(state.verdict(), Ok(()));
        assert_eq!(GATED_INSIDE.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_self_test_run_without_a_thread_is_never_held_by_its_own_gate() {
        fn check() -> Result<(), Error> {
            if TESTING.get() {
                Ok(())
            } else {
                Err(Error::SelfTest("its own calls would wait for it"))
            }
        }
        let cases: [(Check, Result<(), Error>); 2] =
            [(check, Ok(())), (failing_check, failing_check())];
        for (run, verdict) in cases {
            let state = PowerOn::new();
            state.start_on(run, panic_on_failure, |_| Err(std::io::Error::other("no")));
            assert_eq!(state.verdict(), verdict);
            assert_eq!(state.open.load(Ordering::Acquire), verdict.is_ok());
            assert!(!TESTING.get(), "later calls on this thread are gated again");
        }
    }

    #[test]
    fn a_second_start_changes_nothing() {
        let state: &'static PowerOn = Box::leak(Box::new(PowerOn::new()));
        state.start_with(|| Ok(()), panic_on_failure);
        state.start_with(failing_check, panic_on_failure);
        assert_eq!(state.verdict(), Ok(()));
    }
}

#[cfg(test)]
#[path = "power_on_tests.rs"]
mod race_tests;
