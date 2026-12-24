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

/// Busbar's own release whose seal attests every FIPS gate for the selected (test) FIPS backend.
fn attested_first_party() -> (Manifest, Verdict, crate::release_trust::Attest) {
    let gates = crate::release_trust::FIPS_GATES;
    (
        Manifest {
            name: "fixture-store".into(),
            version: "1.6.0".into(),
            ..Manifest::default()
        },
        Verdict::Trusted {
            publisher: FIRST_PARTY_PUBLISHER.into(),
            first_party: true,
        },
        crate::release_trust::Attest {
            backend: "fips".into(),
            gates: gates
                .map(|gate| (gate.to_owned(), "passed".to_owned()))
                .into(),
        },
    )
}

#[test]
fn fips_strict_refuses_an_attested_first_party_plugin_whose_stamp_declares_external_crypto() {
    let _fips = FipsBackend::link();
    let (manifest, verdict, attest) = attested_first_party();
    let known = BTreeMap::new();
    let admit = |strict, stamp| {
        backend_admission(
            &manifest,
            Ok(verdict.clone()),
            Some(&attest),
            strict,
            &known,
            stamp,
        )
    };
    assert!(admit(true, false).is_ok(), "attested, and host crypto only");
    assert!(admit(false, true).is_ok(), "fips_strict is off");
    let refused = admit(true, true).expect_err("fips_strict admits no unverified plugin");
    assert_eq!(refused.kind, RejectKind::ExternalCrypto);
    assert!(refused.reason.contains(EXTERNAL_CRYPTO), "{refused}");

    let classified = classify_fips(&manifest, &verdict, Some(&attest), &known, true).unwrap();
    assert_eq!(classified.status, FipsStatus::Unverified);
}

#[test]
fn an_external_crypto_stamp_never_hides_a_hard_trust_refusal() {
    let _fips = FipsBackend::link();
    let (manifest, _, _) = attested_first_party();
    for (kind, answered) in [
        (RejectKind::Tampered, RejectKind::Tampered),
        (RejectKind::Revoked, RejectKind::Revoked),
        (RejectKind::Unsigned, RejectKind::ExternalCrypto),
    ] {
        let judged = Err(Rejected::new(kind, "refused".into()));
        let refused = backend_admission(&manifest, judged, None, true, &BTreeMap::new(), true);
        assert_eq!(refused.unwrap_err().kind, answered);
    }
}

#[test]
fn a_revoked_digest_is_refused_whatever_its_case() {
    let library = b"a revoked library";
    let digest = sha256_hex(library);
    assert_ne!(digest, digest.to_ascii_uppercase());
    for listed in [digest.clone(), digest.to_ascii_uppercase()] {
        let policy = TrustPolicy {
            revoked: BTreeMap::from([(listed, "the test's reason".into())]),
            allow_untrusted: true,
            ..TrustPolicy::default()
        };
        let refused = evaluate(library, &Manifest::default(), &policy).unwrap_err();
        assert_eq!(refused.kind, RejectKind::Revoked, "{refused}");
    }
}

#[test]
fn a_manifest_version_with_an_empty_identifier_is_refused() {
    let mut manifest = Manifest {
        name: "fixture-store".into(),
        alias: "fixture-store".into(),
        kind: "store".into(),
        publisher: "fixture-publisher".into(),
        ..Manifest::default()
    };
    for (version, valid) in [
        ("1.0.0-rc.1+build.7", true),
        ("1.0.0-", false),
        ("1.0.0-a..b", false),
        ("1.0.0+", false),
    ] {
        manifest.version = version.into();
        let judged = validate_identity_for(&manifest, "busbar", false);
        assert_eq!(judged.is_ok(), valid, "{version}: {:?}", judged.err());
    }
}

/// On a FIPS backend with default posture (`plugins.trust.fips_strict: false`), a first-party
/// release without a FIPS gate claim is ADMITTED by default (non-FIPS/unverified plugins load with
/// loud callouts rather than hard refusal).
#[test]
fn on_a_fips_backend_an_unattested_first_party_seal_loads_by_default() {
    use crate::release_trust::{
        wire, KeysDoc, ReleaseKey, Role, Target, TargetsDoc, PLUGINS_ROLE, PLUGIN_TARGET,
    };

    const LIB: &[u8] = b"\x7fELF the plugin library";
    const NOW: u64 = 1_767_225_600;
    const EXPIRES: u64 = 4_102_444_800;

    let root = SigningKey::from_bytes(&[1u8; 32]);
    let signer = SigningKey::from_bytes(&[2u8; 32]);
    let root_pub = ReleaseKey::Ed25519(root.verifying_key());
    let signer_pub = ReleaseKey::Ed25519(signer.verifying_key());
    let root_id = wire::key_id(&root_pub);
    let signer_id = wire::key_id(&signer_pub);

    let mut manifest = Manifest {
        name: "busbar-store-alpha".into(),
        alias: "alpha".into(),
        kind: "store".into(),
        version: "1.6.0".into(),
        publisher: FIRST_PARTY_PUBLISHER.into(),
        abi_version: 1,
        sha256: sha256_hex(LIB),
        ..Manifest::default()
    };
    let manifest_bytes = canonical_manifest_bytes(&manifest);
    let manifest_sha = sha256_hex(&manifest_bytes);

    let keys_doc = KeysDoc {
        version: 1,
        expires: EXPIRES,
        keys: BTreeMap::from([(signer_id.clone(), signer_pub)]),
        roles: BTreeMap::from([(
            PLUGINS_ROLE.to_owned(),
            Role {
                keyids: vec![signer_id.clone()],
                threshold: 1,
            },
        )]),
        ..KeysDoc::default()
    };
    let keys_val = wire::keys_signed(&keys_doc);
    let keys_sig = root
        .sign(&wire::canonical(&keys_val).unwrap())
        .to_bytes()
        .to_vec();
    let keys_env = wire::write_envelope(&keys_val, &[(root_id, keys_sig)]).unwrap();

    let targets_doc = TargetsDoc {
        role: PLUGINS_ROLE.to_owned(),
        version: 1,
        expires: EXPIRES,
        targets: vec![Target {
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            target: PLUGIN_TARGET.to_owned(),
            sha256: manifest_sha,
            length: manifest_bytes.len() as u64,
            attest: None,
        }],
    };
    let targets_val = wire::targets_signed(&targets_doc);
    let targets_sig = signer
        .sign(&wire::canonical(&targets_val).unwrap())
        .to_bytes()
        .to_vec();
    let targets_env = wire::write_envelope(&targets_val, &[(signer_id, targets_sig)]).unwrap();

    manifest.signature = wire::write_seal(&keys_env, &targets_env).unwrap();

    let policy = TrustPolicy {
        first_party_keys: vec![FirstPartyKey::unnamed(root.verifying_key())],
        release_clock: Some(NOW),
        allow_untrusted: true,
        ..TrustPolicy::default()
    };
    let expected = Verdict::Trusted {
        publisher: FIRST_PARTY_PUBLISHER.into(),
        first_party: true,
    };

    let judged = {
        let _fips = FipsBackend::link();
        evaluate(LIB, &manifest, &policy)
    };
    assert_eq!(
        judged,
        Ok(expected.clone()),
        "default FIPS posture admits unattested first-party plugins with callouts"
    );
    assert_eq!(evaluate(LIB, &manifest, &policy), Ok(expected));
}
