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
