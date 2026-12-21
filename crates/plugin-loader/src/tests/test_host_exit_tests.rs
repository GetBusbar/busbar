// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies that `test_host` delegates early test termination to a caller-supplied exit callback instead of calling `std::process::exit`.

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

#[test]
fn ending_early_leaves_through_the_handed_in_exit() {
    let ended = std::panic::catch_unwind(|| {
        crate::test_host::end_early("probe", recording_exit);
    });
    assert!(ended.is_err());
    assert_eq!(LEFT_WITH.load(std::sync::atomic::Ordering::SeqCst), 0);
}
