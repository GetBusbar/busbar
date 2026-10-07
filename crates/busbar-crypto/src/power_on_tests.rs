// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Crypto calls that meet the closed gate before the started self-test can be waited for.

use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::Duration;

use super::*;

/// Long enough for a call that is not held to have come through.
const HELD: Duration = Duration::from_millis(200);
/// A call still held after this is deadlocked.
const DEADLOCKED: Duration = Duration::from_secs(30);

fn state() -> &'static PowerOn {
    Box::leak(Box::new(PowerOn::new()))
}

fn refuse(error: Error) -> ! {
    panic!("refused: {error}")
}

/// One crypto call on a thread of its own: it is heard from once the gate lets it through.
fn call(state: &'static PowerOn) -> Receiver<()> {
    let (through, heard) = channel();
    std::thread::spawn(move || {
        state.gate();
        let _ = through.send(());
    });
    heard
}

fn assert_held(call: &Receiver<()>) {
    assert_eq!(
        call.recv_timeout(HELD),
        Err(RecvTimeoutError::Timeout),
        "a crypto call was not held for the started self-test's verdict"
    );
}

fn assert_through(call: &Receiver<()>) {
    assert_eq!(
        call.recv_timeout(DEADLOCKED),
        Ok(()),
        "a crypto call is still held after the self-test passed"
    );
}

#[test]
fn a_call_made_while_the_self_test_is_being_spawned_waits_for_it() {
    static RAN: AtomicBool = AtomicBool::new(false);
    let state = state();
    let mut early = None;
    state.start_on(
        || {
            RAN.store(true, Ordering::Release);
            Ok(())
        },
        refuse,
        |check| {
            let held = call(state);
            assert_held(&held);
            early = Some(held);
            std::thread::Builder::new().spawn(move || as_the_test(check))
        },
    );
    assert_through(&early.expect("the spawn ran"));
    assert!(
        RAN.load(Ordering::Acquire),
        "the call was let through by some other self-test than the started one"
    );
}

#[test]
fn a_call_made_while_the_self_test_runs_without_a_thread_waits_for_it() {
    static STATE: OnceLock<&'static PowerOn> = OnceLock::new();
    static EARLY: Mutex<Option<Receiver<()>>> = Mutex::new(None);
    fn check() -> Result<(), Error> {
        let state = STATE.get().expect("set before the start");
        state.gate();
        let held = call(state);
        assert_held(&held);
        *EARLY.lock().unwrap() = Some(held);
        Ok(())
    }
    let state = STATE.get_or_init(state);
    state.start_on(check, refuse, |_| Err(std::io::Error::other("no threads")));
    assert!(state.open.load(Ordering::Acquire));
    assert_through(&EARLY.lock().unwrap().take().expect("the self-test ran"));
}

#[test]
fn a_second_start_does_not_return_before_the_gate_is_closed_and_the_self_test_can_be_waited_for() {
    let state = state();
    let mut second = None;
    state.start_on(
        || Ok(()),
        refuse,
        |check| {
            let other = std::thread::spawn(move || state.start_with(|| Ok(()), refuse));
            std::thread::sleep(HELD);
            assert!(
                !other.is_finished(),
                "a second start returned in the middle of the first"
            );
            second = Some(other);
            std::thread::Builder::new().spawn(move || as_the_test(check))
        },
    );
    second.expect("the spawn ran").join().unwrap();
    assert_eq!(state.verdict(), Ok(()));
}

#[test]
fn a_self_test_that_panics_leaves_later_calls_on_its_thread_gated() {
    let panicked = std::panic::catch_unwind(|| as_the_test(|| panic!("the test's own panic")));
    assert!(panicked.is_err());
    assert!(!TESTING.get());
}
