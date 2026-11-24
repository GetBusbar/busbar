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
    assert!(!fips_backend_selected());
    let first = FipsBackend::link();
    let second = FipsBackend::link();
    assert!(fips_backend_selected());

    drop(first);
    assert!(fips_backend_selected());

    drop(second);
    assert!(!fips_backend_selected());
}

#[test]
fn fips_backend_guard_is_local_to_the_thread_that_links_it() {
    let parent = FipsBackend::link();
    std::thread::spawn(|| {
        assert!(!fips_backend_selected());
        let child = FipsBackend::link();
        assert!(fips_backend_selected());
        drop(child);
        assert!(!fips_backend_selected());
    })
    .join()
    .expect("FIPS guard assertions failed on child thread");

    assert!(fips_backend_selected());
    drop(parent);
    assert!(!fips_backend_selected());
}

#[test]
fn native_former_names_enforce_alias_and_count() {
    let mut manifest = Manifest {
        name: "fixture-store".into(),
        alias: "fixture".into(),
        kind: "store".into(),
        version: "1.6.0".into(),
        publisher: "fixture-publisher".into(),
        former_names: vec![
            "old-fixture".into(),
            "fixture".into(),
            "first-fixture".into(),
        ],
        ..Manifest::default()
    };
    validate_identity_for(&manifest, "busbar", true).expect("distinct names include the alias");

    manifest.former_names.retain(|name| name != "fixture");
    let error = validate_identity_for(&manifest, "busbar", true).unwrap_err();
    assert!(
        error.contains("must contain the alias exactly once"),
        "{error}"
    );

    manifest
        .former_names
        .extend(["fixture", "fixture"].map(str::to_owned));
    assert_eq!(
        validate_identity_for(&manifest, "busbar", true).unwrap_err(),
        "manifest former name 'fixture' repeats another name of the plugin"
    );

    manifest.former_names.extend(
        [
            "second-fixture",
            "third-fixture",
            "fourth-fixture",
            "fifth-fixture",
            "sixth-fixture",
        ]
        .map(str::to_owned),
    );
    let error = validate_identity_for(&manifest, "busbar", true).unwrap_err();
    assert!(error.contains("at most eight words"), "{error}");
}
