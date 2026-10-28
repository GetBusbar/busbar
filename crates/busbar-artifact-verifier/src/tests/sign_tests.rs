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

/// FIPS admission of busbar's own release when its seal attests no FIPS gate: a FIPS backend loads it
/// under `fips_strict: false` and refuses it `crypto_unattested` under `fips_strict: true`.
/// busbar-engine-fips's guard requires this test by name.
#[test]
fn on_a_fips_backend_an_unattested_first_party_seal_loads_by_default() {
    let (manifest, policy) = sealed_release(None, false);
    let open = TrustPolicy {
        fips_strict: false,
        ..policy
    };
    let strict = TrustPolicy {
        fips_strict: true,
        ..open.clone()
    };
    let first_party = Ok(Verdict::Trusted {
        publisher: FIRST_PARTY_PUBLISHER.into(),
        first_party: true,
    });

    let fips = FipsBackend::link();
    assert_eq!(evaluate(SEALED_LIB, &manifest, &open), first_party);
    let refused =
        evaluate(SEALED_LIB, &manifest, &strict).expect_err("strict FIPS refuses the seal");
    assert_eq!(
        refused.kind,
        RejectKind::CryptoUnattested,
        "{}",
        refused.reason
    );

    // The refusal is the FIPS backend's: without one the same strict policy loads the same seal.
    drop(fips);
    assert_eq!(evaluate(SEALED_LIB, &manifest, &strict), first_party);
}

const SEALED_LIB: &[u8] = b"\x7fELF the plugin library";

fn first_party_manifest() -> Manifest {
    Manifest {
        name: "busbar-store-alpha".into(),
        alias: "alpha".into(),
        kind: "store".into(),
        version: "1.6.0".into(),
        publisher: FIRST_PARTY_PUBLISHER.into(),
        abi_version: 1,
        sha256: sha256_hex(SEALED_LIB),
        ..Manifest::default()
    }
}

/// A P-256 release key: first-party plugins are signed with P-256.
struct P256Signer(busbar_crypto::ecdsa_p256::KeyPair);

impl P256Signer {
    fn new() -> Self {
        let pkcs8 = busbar_crypto::ecdsa_p256::generate_pkcs8().expect("a P-256 test key");
        Self(busbar_crypto::ecdsa_p256::from_pkcs8(&pkcs8).expect("the key just generated"))
    }

    fn release_key(&self) -> ReleaseKey {
        ReleaseKey::P256(self.0.public_key())
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.0.sign_asn1(message).expect("a P-256 test signature")
    }
}

/// A P-256 release chain (root, keys document, release manifest) carrying the gate claim and digest
/// revocation asked for. Returns the sealed manifest and the policy that trusts its root.
fn sealed_release(
    attest: Option<crate::release_trust::Attest>,
    revoked: bool,
) -> (Manifest, TrustPolicy) {
    use crate::release_trust::{
        wire, KeysDoc, Role, Target, TargetsDoc, PLUGINS_ROLE, PLUGIN_TARGET,
    };
    let root = P256Signer::new();
    let signer = P256Signer::new();
    let root_key = root.release_key();
    let signing_key = signer.release_key();
    let signer_id = wire::key_id(&signing_key);
    let expires = wire::parse_time("2100-01-01T00:00:00Z").expect("test expiry is valid");
    let mut manifest = first_party_manifest();
    let canonical = canonical_manifest_bytes(&manifest);
    let mut keys = KeysDoc {
        version: 1,
        expires,
        keys: [(signer_id.clone(), signing_key)].into_iter().collect(),
        roles: [(
            PLUGINS_ROLE.into(),
            Role {
                keyids: vec![signer_id.clone()],
                threshold: 1,
            },
        )]
        .into_iter()
        .collect(),
        ..KeysDoc::default()
    };
    if revoked {
        keys.revoked_digests
            .insert(sha256_hex(&canonical), "pulled for a defect".into());
    }
    let targets = TargetsDoc {
        role: PLUGINS_ROLE.into(),
        version: 1,
        expires,
        targets: vec![Target {
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            target: PLUGIN_TARGET.into(),
            sha256: sha256_hex(&canonical),
            length: canonical.len() as u64,
            attest,
        }],
    };
    let keys_payload = wire::keys_signed(&keys);
    let keys_bytes = wire::canonical(&keys_payload).expect("test keys canonicalize");
    let keys_envelope = wire::write_envelope(
        &keys_payload,
        &[(wire::key_id(&root_key), root.sign(&keys_bytes))],
    )
    .expect("test root envelope encodes");
    let targets_payload = wire::targets_signed(&targets);
    let targets_bytes = wire::canonical(&targets_payload).expect("test targets canonicalize");
    let targets_envelope = wire::write_envelope(
        &targets_payload,
        &[(signer_id, signer.sign(&targets_bytes))],
    )
    .expect("test signer envelope encodes");
    manifest.signature =
        wire::write_seal(&keys_envelope, &targets_envelope).expect("test seal encodes");
    let policy = TrustPolicy {
        first_party_keys: vec![FirstPartyKey {
            id: "busbar-plugins-root".into(),
            key: root.release_key(),
        }],
        ..TrustPolicy::default()
    };
    (manifest, policy)
}

fn attest(backend: &str, gates: &[&str]) -> crate::release_trust::Attest {
    crate::release_trust::Attest {
        backend: backend.into(),
        gates: gates
            .iter()
            .map(|g| {
                (
                    g.to_string(),
                    "0123456789abcdef0123456789abcdef01234567".to_string(),
                )
            })
            .collect(),
    }
}

fn on_fips(manifest: &Manifest, policy: &TrustPolicy) -> Result<Verdict, Rejected> {
    let _fips = FipsBackend::link();
    evaluate(SEALED_LIB, manifest, policy)
}

fn trusted_first_party() -> Verdict {
    Verdict::Trusted {
        publisher: FIRST_PARTY_PUBLISHER.into(),
        first_party: true,
    }
}

fn strictly(policy: &TrustPolicy) -> TrustPolicy {
    TrustPolicy {
        fips_strict: true,
        ..policy.clone()
    }
}

#[test]
fn on_a_fips_backend_a_release_attesting_both_gates_for_it_loads_as_first_party() {
    let (m, policy) = sealed_release(
        Some(attest("fips", &["crypto-graph", "fips-verify"])),
        false,
    );
    assert_eq!(on_fips(&m, &policy), Ok(trusted_first_party()));
    assert_eq!(on_fips(&m, &strictly(&policy)), Ok(trusted_first_party()));
    assert_eq!(evaluate(SEALED_LIB, &m, &policy), Ok(trusted_first_party()));
}

#[test]
fn on_a_fips_backend_a_release_missing_a_gate_or_attesting_another_backend_loads_by_default() {
    for claim in [
        attest("fips", &["crypto-graph"]),
        attest("fips", &["fips-verify", "extra-gate"]),
        attest("software", &["crypto-graph", "fips-verify"]),
    ] {
        let (m, policy) = sealed_release(Some(claim.clone()), false);
        let open = TrustPolicy {
            allow_untrusted: true,
            ..policy
        };
        assert_eq!(
            on_fips(&m, &open),
            Ok(trusted_first_party()),
            "{claim:?}: fips_strict=false admits unattested releases with callouts"
        );
        assert_eq!(evaluate(SEALED_LIB, &m, &open), Ok(trusted_first_party()));
        let refused = on_fips(&m, &strictly(&open)).expect_err("fips_strict=true refuses it");
        assert_eq!(refused.kind, RejectKind::CryptoUnattested, "{claim:?}");
    }
}

#[test]
fn a_revoked_attested_release_keeps_its_revoked_refusal_on_a_fips_backend() {
    let (m, policy) = sealed_release(Some(attest("fips", &["crypto-graph", "fips-verify"])), true);
    for policy in [strictly(&policy), policy] {
        let refused = on_fips(&m, &policy).expect_err("refused");
        assert_eq!(refused.kind, RejectKind::Revoked, "{}", refused.reason);
        assert!(
            refused.reason.contains("(digest-revoked)"),
            "the reason names the audit code: {}",
            refused.reason
        );
    }
}

#[test]
fn mldsa65_release_pubkey_parsing_accepts_named_lowercase_hex_and_refuses_malformed() {
    let sk = crypto::mldsa65::SigningKey::from_seed(&[81; 32]).unwrap();
    let hex_pk = hex::encode(sk.verifying_key().as_bytes());
    let spec = format!("busbar-pq-root:mldsa65:{hex_pk}");
    let parsed = parse_release_keys(&spec).expect("valid named mldsa65 root");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].id, "busbar-pq-root");
    assert_eq!(parsed[0].key.algorithm(), "mldsa65");
    assert_eq!(parsed[0].key.public_hex(), hex_pk);

    // Uppercase hex is refused (strict canonical lowercase grammar).
    let upper = format!("busbar-pq-root:mldsa65:{}", hex_pk.to_ascii_uppercase());
    assert!(parse_release_keys(&upper).is_err());
    // Truncated key is refused.
    assert!(parse_release_keys("busbar-pq-root:mldsa65:001122").is_err());
    // Unnamed bare hex is refused for ML-DSA-65.
    assert!(parse_release_keys(&hex_pk).is_err());
}

#[test]
fn canonical_manifest_bytes_ignores_mldsa65_signature() {
    let base = Manifest {
        name: "acme-store".into(),
        alias: "acme".into(),
        kind: "store".into(),
        version: "1.6.0".into(),
        publisher: "acme".into(),
        sha256: sha256_hex(SEALED_LIB),
        ..Manifest::default()
    };
    let mut with_pq = base.clone();
    with_pq.mldsa65_signature = Some("ab".repeat(crypto::mldsa65::SIGNATURE_LEN));
    assert_eq!(
        canonical_manifest_bytes(&base),
        canonical_manifest_bytes(&with_pq)
    );
}

#[test]
fn m16_first_party_manifest_refuses_mldsa65_signature_even_with_valid_seal() {
    let (mut manifest, policy) = sealed_release(None, false);
    assert!(evaluate(SEALED_LIB, &manifest, &policy).is_ok());

    let pq_sk = crypto::mldsa65::SigningKey::from_seed(&[82; 32]).unwrap();
    manifest = cosign_mldsa65(&pq_sk, manifest).unwrap();
    assert!(manifest.mldsa65_signature.is_some());

    let refused = evaluate(SEALED_LIB, &manifest, &policy)
        .expect_err("M16: first-party manifest must refuse mldsa65_signature");
    assert_eq!(refused.kind, RejectKind::Tampered, "{}", refused.reason);
    assert!(refused.reason.contains("mldsa65_signature"), "{refused}");

    let checks = crate::release_trust::Checks {
        now: 1,
        keys_floor: 0,
        enforce_expiry: false,
    };
    assert!(matches!(
        first_party_signer_for(
            &manifest,
            SEALED_LIB,
            &policy.first_party_keys,
            checks,
            crate::release_trust::PLUGIN_TARGET,
        ),
        Err(FirstPartyUnverified::Malformed(_))
    ));
}

#[test]
fn m18_third_party_hybrid_publisher_enforces_ed25519_and_mldsa65_fail_closed() {
    let ed_sk = SigningKey::from_bytes(&[91; 32]);
    let ed_other = SigningKey::from_bytes(&[92; 32]);
    let pq_sk = crypto::mldsa65::SigningKey::from_seed(&[93; 32]).unwrap();
    let pq_other = crypto::mldsa65::SigningKey::from_seed(&[94; 32]).unwrap();

    let ed_hex = hex::encode(ed_sk.verifying_key().as_bytes());
    let pq_entry = format!("mldsa65:{}", hex::encode(pq_sk.verifying_key().as_bytes()));
    let allowed = vec!["acme-store".to_owned()];
    let floors = BTreeMap::new();

    let make_policy = |keys: Vec<(&str, bool)>| {
        let publishers = [("acme", allowed.as_slice(), keys)];
        TrustPolicy::from_config_with_roots(
            TrustInput {
                publishers: &publishers,
                allow_untrusted: false,
                min_versions: &floors,
                first_party_floors: &floors,
                binary_version: "1.6.0",
            },
            None,
        )
    };

    // PQ-only third-party publisher without a classical Ed25519 key is refused at config time.
    assert!(make_policy(vec![(pq_entry.as_str(), false)]).is_err());

    let hybrid_policy = make_policy(vec![(ed_hex.as_str(), false), (pq_entry.as_str(), false)])
        .expect("hybrid third-party policy");

    let base = Manifest {
        name: "acme-store".into(),
        alias: "acme".into(),
        kind: "store".into(),
        version: "1.6.0".into(),
        publisher: "acme".into(),
        abi_version: 1,
        ..Manifest::default()
    };
    let ed_only = sign(&ed_sk, base.clone(), SEALED_LIB);
    let dual = cosign_mldsa65(&pq_sk, ed_only.clone()).unwrap();

    // Valid dual-sig succeeds and records both classical and ML-DSA-65 signer key IDs.
    let (verdict, proof) =
        evaluate_with_verification(SEALED_LIB, &dual, &hybrid_policy).expect("valid dual-sig");
    assert_eq!(
        verdict,
        Verdict::Trusted {
            publisher: "acme".into(),
            first_party: false,
        }
    );
    assert_eq!(proof.signers.len(), 2);

    // Missing mldsa65_signature when publisher has ML-DSA-65 keys pinned fails closed.
    let err = evaluate(SEALED_LIB, &ed_only, &hybrid_policy).unwrap_err();
    assert_eq!(err.kind, RejectKind::Tampered);

    // Tampered manifest payload fails closed.
    let mut tampered = dual.clone();
    tampered.description = "tampered".into();
    let err = evaluate(SEALED_LIB, &tampered, &hybrid_policy).unwrap_err();
    assert_eq!(err.kind, RejectKind::Tampered);

    // Wrong ML-DSA-65 key fails closed.
    let wrong_pq = cosign_mldsa65(&pq_other, ed_only.clone()).unwrap();
    let err = evaluate(SEALED_LIB, &wrong_pq, &hybrid_policy).unwrap_err();
    assert_eq!(err.kind, RejectKind::Tampered);

    // Malformed ML-DSA-65 signature fails closed.
    let mut malformed = dual.clone();
    malformed.mldsa65_signature = Some("deadbeef".into());
    let err = evaluate(SEALED_LIB, &malformed, &hybrid_policy).unwrap_err();
    assert_eq!(err.kind, RejectKind::Tampered);

    // Non-domain-separated raw canonical_manifest_bytes ML-DSA-65 sig fails closed.
    let mut raw_domain = ed_only.clone();
    raw_domain.mldsa65_signature = Some(hex::encode(
        pq_sk.sign(&canonical_manifest_bytes(&ed_only)).unwrap(),
    ));
    let err = evaluate(SEALED_LIB, &raw_domain, &hybrid_policy).unwrap_err();
    assert_eq!(err.kind, RejectKind::Tampered);

    // Bad Ed25519 + valid ML-DSA-65 fails closed.
    let bad_ed = cosign_mldsa65(&pq_sk, sign(&ed_other, base, SEALED_LIB)).unwrap();
    let err = evaluate(SEALED_LIB, &bad_ed, &hybrid_policy).unwrap_err();
    assert_eq!(err.kind, RejectKind::Tampered);

    // Revoked ML-DSA-65 key fails closed with Revoked (never drops to Ed25519-only).
    let revoked_pq_policy = make_policy(vec![(ed_hex.as_str(), false), (pq_entry.as_str(), true)])
        .expect("revoked pq policy");
    let err = evaluate(SEALED_LIB, &dual, &revoked_pq_policy).unwrap_err();
    assert_eq!(err.kind, RejectKind::Revoked);
    let err_missing = evaluate(SEALED_LIB, &ed_only, &revoked_pq_policy).unwrap_err();
    assert_eq!(err_missing.kind, RejectKind::Revoked);

    // Unpinned third-party publisher (no ML-DSA-65 keys configured) accepts Ed25519-only gracefully.
    let unpinned_policy = make_policy(vec![(ed_hex.as_str(), false)]).expect("unpinned policy");
    assert_eq!(
        evaluate(SEALED_LIB, &ed_only, &unpinned_policy),
        Ok(Verdict::Trusted {
            publisher: "acme".into(),
            first_party: false,
        })
    );
}
