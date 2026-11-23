// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests of items the verifier keeps private or test-gated.
use super::*;

#[test]
fn rejected_display_carries_the_reason() {
    let r = Rejected::new(
        RejectKind::Unsigned,
        "manifest carries no signature".to_string(),
    );
    assert_eq!(
        r.to_string(),
        "plugin rejected: manifest carries no signature"
    );
}

#[test]
fn fips_backend_stays_linked_until_the_last_guard_is_dropped() {
    assert!(!fips_backend_linked());
    let first = FipsBackend::link();
    let second = FipsBackend::link();
    assert!(fips_backend_linked());

    drop(first);
    assert!(fips_backend_linked());

    drop(second);
    assert!(!fips_backend_linked());
}

#[test]
fn fips_backend_guard_is_local_to_the_thread_that_links_it() {
    let parent = FipsBackend::link();
    std::thread::spawn(|| {
        assert!(!fips_backend_linked());
        let child = FipsBackend::link();
        assert!(fips_backend_linked());
        drop(child);
        assert!(!fips_backend_linked());
    })
    .join()
    .expect("FIPS guard assertions failed on child thread");

    assert!(fips_backend_linked());
    drop(parent);
    assert!(!fips_backend_linked());
}
