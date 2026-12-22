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
    assert!(validate_identity_for(&manifest, "busbar", true)
        .expect("distinct names include the alias")
        .is_none());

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

#[test]
fn fix1_a_native_plugin_whose_alias_is_its_name_needs_no_former_name() {
    let mut manifest = Manifest {
        name: "fixture-store".into(),
        alias: "fixture-store".into(),
        kind: "store".into(),
        version: "1.6.0".into(),
        publisher: "fixture-publisher".into(),
        ..Manifest::default()
    };
    assert!(validate_identity_for(&manifest, "busbar", true)
        .expect("the alias is the name")
        .is_none());

    manifest.former_names = vec!["fixture-store".into()];
    assert_eq!(
        validate_identity_for(&manifest, "busbar", true).unwrap_err(),
        "manifest former name 'fixture-store' repeats another name of the plugin"
    );

    manifest.alias = "fixture".into();
    manifest.former_names = vec!["old-fixture".into()];
    let error = validate_identity_for(&manifest, "busbar", true).unwrap_err();
    assert!(
        error.contains("must contain the alias exactly once"),
        "{error}"
    );
}

#[test]
fn fix1_reference_fields_refuse_a_blob_that_is_not_whole_entries() {
    use crate::metadata::extensions::{reference_fields, EXT_REFERENCE_FIELDS};

    let mut blob = u16::try_from(EXT_REFERENCE_FIELDS.len())
        .expect("a short key")
        .to_le_bytes()
        .to_vec();
    blob.extend_from_slice(EXT_REFERENCE_FIELDS.as_bytes());
    let value = br#"["region"]"#;
    blob.extend_from_slice(
        &u32::try_from(value.len())
            .expect("a short value")
            .to_le_bytes(),
    );
    blob.extend_from_slice(value);
    assert_eq!(reference_fields(&blob), Ok(vec!["region".to_string()]));
    assert_eq!(reference_fields(&[]), Ok(Vec::new()));

    assert!(
        reference_fields(&blob[..blob.len() - 1]).is_err(),
        "a cut entry must not read as absent"
    );
    let mut trailing = blob.clone();
    trailing.push(0);
    assert!(reference_fields(&trailing).is_err(), "a byte past the end");
    // An entry whose value claims to run past the end hides the one behind it.
    let mut hidden = vec![1, 0, b'x', 0xFF, 0xFF, 0, 0];
    hidden.extend_from_slice(&blob);
    assert!(reference_fields(&hidden).is_err(), "a hidden entry");
}

#[test]
fn trust_configuration_reports_invalid_embedded_roots_even_with_opt_in() {
    let floors = BTreeMap::new();
    let input = TrustInput {
        publishers: &[],
        allow_untrusted: true,
        min_versions: &floors,
        first_party_floors: &floors,
        binary_version: "1.6.0",
    };
    assert!(TrustPolicy::from_config_with_roots(input, None)
        .unwrap()
        .first_party_keys
        .is_empty());
    let error = TrustPolicy::from_config_with_roots(input, Some("invalid"))
        .err()
        .unwrap();
    assert!(error.contains(RELEASE_KEYS_ENV), "{error}");
}

#[test]
fn canonical_fields_match_the_wire_manifest_with_only_signature_omitted() {
    for manifest in [
        Manifest::default(),
        Manifest {
            signature: "fixture seal".into(),
            host: Some("busbar".into()),
            statement: Some("00".into()),
            settings_schema: Some("{}".into()),
            former_names: vec!["older".into()],
            declares: Declares {
                disk: true,
                ..Default::default()
            },
            ..Default::default()
        },
    ] {
        let mut wire = json::to_value(&manifest).unwrap();
        wire.as_object_mut().unwrap().remove("signature");
        assert_eq!(
            canonical_manifest_bytes(&manifest),
            json::to_vec(&wire).unwrap()
        );
    }
}
