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
