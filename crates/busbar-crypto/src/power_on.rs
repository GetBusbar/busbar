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

/// One process's power-on state (the static below; a test makes its own).
pub(crate) struct PowerOn {
    /// Calls may pass without waiting: no self-test was started, or the started one passed.
    open: AtomicBool,
    started: AtomicBool,
    thread: Mutex<Option<JoinHandle<Result<(), Error>>>>,
    verdict: OnceLock<Result<(), Error>>,
    failure: OnceLock<fn(Error) -> !>,
}

static PROCESS: PowerOn = PowerOn::new();

thread_local! {
    /// The self-test's own thread: its calls through the facade are the test, never held by it.
    static TESTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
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
            thread: Mutex::new(None),
            verdict: OnceLock::new(),
            failure: OnceLock::new(),
        }
    }

    pub(crate) fn start_with(&self, check: fn() -> Result<(), Error>, on_failure: fn(Error) -> !) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.failure.set(on_failure);
        self.open.store(false, Ordering::Release);
        let spawned = std::thread::Builder::new()
            .name("busbar-self-test".into())
            .spawn(move || {
                TESTING.with(|testing| testing.set(true));
                check()
            });
        match spawned {
            Ok(handle) => {
                *self.thread.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
            }
            Err(_) => self.run_here(check),
        }
    }

    /// No thread to run it on: the self-test runs here, before anything else, as before. This thread is the test's
    /// own meanwhile, or its first crypto call would wait on the verdict it is there to make.
    fn run_here(&self, check: fn() -> Result<(), Error>) {
        TESTING.set(true);
        let _ = self.verdict.set(check());
        TESTING.set(false);
        let passed = matches!(self.verdict.get(), Some(Ok(())));
        self.open.store(passed, Ordering::Release);
    }

    pub(crate) fn verdict(&self) -> Result<(), Error> {
        *self.verdict.get_or_init(|| {
            let handle = self
                .thread
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let verdict = match handle {
                Some(handle) => handle.join().unwrap_or(Err(Error::SelfTest(
                    "the self-test thread ended without a verdict",
                ))),
                None => crate::self_test(),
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
        type Check = fn() -> Result<(), Error>;
        let cases: [(Check, Result<(), Error>); 2] =
            [(check, Ok(())), (failing_check, failing_check())];
        for (run, verdict) in cases {
            let state = PowerOn::new();
            state.open.store(false, Ordering::Release);
            state.run_here(run);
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
