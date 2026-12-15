// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-STALE-PANIC (ABI-MIN3-INTERFACE §14): A stash after a panic mid-poll FAULTs StaleHandle; CURRENT is restored;
//! the negative controls must be red.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use crate::bridge_fixture::{self as fx, Describe, Status};

/// Chain X stashes its `ChainBytes` and panics mid-poll (FAULT). Afterwards, on the same thread: a sync crossing
/// that reads the stash FAULTs StaleHandle; a sync crossing that polls a Need future FAULTs NeedOutsideAsync (the
/// bridge's CURRENT was restored on unwind, so no dead chain's mail is reachable); a later chain of X's instance
/// that reads the stash FAULTs StaleHandle (the second panic, from a stale read); and a fresh chain still works.
///
/// The guard's restore on unwind is also pinned by `bridge::tests` in busbar-plugin-sdk. The bare-store
/// negative control is `the_bare_store_build_fails_the_case` below; the zero-TLS-access control is
/// busbar-plugin-sdk's (its bridge owns the abi thread-locals a sync entry could touch).
#[test]
#[cfg(not(busbar_abi_test_bare_current))]
fn a_stale_stash_after_a_panic_faults() {
    the_case();
}

/// The round-13 negative control: in the test-only build `--cfg busbar_abi_test_bare_current`, busbar-ffi's
/// `CurrentGuard` sets CURRENT with a bare store and never restores it, so after the panic CURRENT still names
/// the dead chain, the stale read is let through, and the case must fail. CI job `ffi` (busbar-release
/// `ci/core.yml`) runs this file under that cfg and so requires the case red.
#[test]
#[cfg(busbar_abi_test_bare_current)]
#[should_panic(expected = "stale stash read after panic must FAULT")]
fn the_bare_store_build_fails_the_case() {
    the_case();
}

fn the_case() {
    let instance = fx::instance();
    // Lent, as the engine host lends a request: the stash then points into host memory that outlives the
    // chain, so a stale read let through in the bare build is a wrong answer, not a read of a freed buffer.
    assert_eq!(fx::done_lent(&instance, b"stash-panic"), Status::FAULT);
    assert_eq!(
        fx::describe(Describe::ReadPanicked),
        Status::FAULT,
        "stale stash read after panic must FAULT"
    );
    assert_eq!(fx::describe(Describe::PollNeed), Status::FAULT);
    assert_eq!(fx::done(&instance, b"read-panicked"), Status::FAULT);
    let other = fx::instance();
    let mut chain = fx::parked(&other, b"secret");
    assert_eq!(
        fx::resume_secret(&mut chain, b"fresh", &mut fx::lease()),
        Some(Status::OK)
    );
}
