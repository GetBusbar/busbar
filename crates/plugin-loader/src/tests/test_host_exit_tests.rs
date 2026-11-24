// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The loader has no exit of its own: the one way a process ends is `root::exit::exit`, which hands an
//! unpublished first start over first (FIRST-START-TAKEOVER §2.7). The test host that ends a test early
//! therefore ends it through an exit root hands in, not through `std::process::exit`.

/// The test host names no `process::exit`: a second exit function beside root's would leave without the hand-over.
#[test]
fn the_test_host_calls_no_process_exit_of_its_own() {
    let source = include_str!("../test_host.rs");
    let calls: Vec<&str> = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .filter(|line| line.contains("process::exit"))
        .collect();
    assert!(
        calls.is_empty(),
        "plugin-loader's test_host exits the process itself: {calls:?}"
    );
}

static LEFT_WITH: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

fn recording_exit(code: i32) -> ! {
    LEFT_WITH.store(code, std::sync::atomic::Ordering::SeqCst);
    panic!("left through the handed-in exit");
}

/// A test that ends early leaves through the exit handed in, with code 0, and through nothing else.
#[test]
fn ending_early_leaves_through_the_handed_in_exit() {
    let ended = std::panic::catch_unwind(|| {
        crate::test_host::end_early("probe", Some(recording_exit));
    });
    assert!(ended.is_err());
    assert_eq!(LEFT_WITH.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// With no exit handed in the test fails (it does not end the process by another way).
#[test]
fn ending_early_with_no_exit_handed_in_fails_the_test() {
    let ended = std::panic::catch_unwind(|| {
        crate::test_host::end_early("probe", None);
    });
    assert!(ended.is_err());
}
