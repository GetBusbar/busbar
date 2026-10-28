// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The work a seal's signature lists can ask for.

use std::cell::Cell;

use super::*;
use crate::sign::{FirstPartyKey, Signer as _, SigningKey};
use crate::verification::{Operation, Phase, Unavailable};

const EXPIRES: u64 = 4_102_444_800;
const CHECKS: Checks = Checks {
    now: 1,
    keys_floor: 0,
    enforce_expiry: true,
};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(key: &SigningKey) -> ReleaseKey {
    ReleaseKey::Ed25519(key.verifying_key())
}

fn id(key: &SigningKey) -> String {
    wire::key_id(&public(key))
}

fn root(key: &SigningKey) -> FirstPartyKey {
    FirstPartyKey::unnamed(key.verifying_key())
}

fn bogus(key: &SigningKey) -> (String, Vec<u8>) {
    (id(key), vec![0; 64])
}

/// `doc` with the signatures `list` makes over its signed bytes.
fn signed<T>(
    doc: T,
    signed_bytes: Vec<u8>,
    list: impl FnOnce(&[u8]) -> Vec<(String, Vec<u8>)>,
) -> Signed<T> {
    let signatures = list(&signed_bytes);
    Signed {
        doc,
        signed_bytes,
        signatures,
    }
}

fn by(key: &SigningKey, bytes: &[u8]) -> (String, Vec<u8>) {
    (id(key), key.sign(bytes).to_bytes().to_vec())
}

/// A keys document delegating the plugins role to `signers` at `threshold`.
fn keys_doc(signers: &[&SigningKey], threshold: u64) -> KeysDoc {
    KeysDoc {
        version: 1,
        expires: EXPIRES,
        keys: signers.iter().map(|k| (id(k), public(k))).collect(),
        roles: BTreeMap::from([(
            PLUGINS_ROLE.to_owned(),
            Role {
                keyids: signers.iter().map(|k| id(k)).collect(),
                threshold,
            },
        )]),
        ..KeysDoc::default()
    }
}

fn targets_doc() -> TargetsDoc {
    TargetsDoc {
        role: PLUGINS_ROLE.to_owned(),
        version: 1,
        expires: EXPIRES,
        targets: vec![Target {
            name: "fixture".to_owned(),
            version: "1.0.0".to_owned(),
            target: PLUGIN_TARGET.to_owned(),
            sha256: "ab".repeat(32),
            length: 1,
            attest: None,
        }],
    }
}

/// Verify the chain: its outcome, the signature verifications and the digests it took.
fn judge(
    roots: &[FirstPartyKey],
    keys: &Signed<KeysDoc>,
    targets: &Signed<TargetsDoc>,
) -> (Result<Verified, SealRefusal>, usize, usize) {
    let (verifications, digests) = (Cell::new(0), Cell::new(0));
    let authority = |operation: Operation, phase: Phase| -> Result<(), Unavailable> {
        let count = match operation {
            Operation::Ed25519Verify => &verifications,
            Operation::Sha256 => &digests,
            _ => return Ok(()),
        };
        if phase == Phase::Before {
            count.set(count.get() + 1);
        }
        Ok(())
    };
    let sha256 = "ab".repeat(32);
    let subject = Subject {
        name: "fixture",
        version: "1.0.0",
        target: PLUGIN_TARGET,
        sha256: &sha256,
        lib_sha256: &sha256,
    };
    let outcome = verify_release_guarded(
        &Verifier::new(&authority),
        roots,
        ReleaseDocuments::Parsed(keys, targets),
        subject,
        CHECKS,
    )
    .map_err(|error| match error {
        VerificationError::Refused(refusal) => refusal,
        VerificationError::Unavailable(error) => panic!("{error}"),
    });
    (outcome, verifications.get(), digests.get())
}

fn keys_signed_by(
    doc: KeysDoc,
    list: impl FnOnce(&[u8]) -> Vec<(String, Vec<u8>)>,
) -> Signed<KeysDoc> {
    let bytes = wire::canonical(&wire::keys_signed(&doc)).unwrap();
    signed(doc, bytes, list)
}

fn targets_signed_by(list: impl FnOnce(&[u8]) -> Vec<(String, Vec<u8>)>) -> Signed<TargetsDoc> {
    let doc = targets_doc();
    let bytes = wire::canonical(&wire::targets_signed(&doc)).unwrap();
    signed(doc, bytes, list)
}

#[test]
fn repeated_bogus_signatures_cost_one_verification_a_key_id() {
    let (first, second, signer) = (key(1), key(2), key(3));
    let roots = [root(&first), root(&second)];

    let keys = keys_signed_by(keys_doc(&[&signer], 1), |_| {
        std::iter::repeat_n([bogus(&first), bogus(&second)], 50)
            .flatten()
            .collect()
    });
    let targets = targets_signed_by(|bytes| vec![by(&signer, bytes)]);
    let (outcome, verifications, digests) = judge(&roots, &keys, &targets);
    assert!(matches!(outcome, Err(SealRefusal::KeysSignature { .. })));
    assert_eq!(verifications, 2, "one for each embedded root");
    assert_eq!(digests, 2, "each root's key id is computed once");

    let keys = keys_signed_by(keys_doc(&[&signer], 1), |bytes| vec![by(&first, bytes)]);
    let targets = targets_signed_by(|_| vec![bogus(&signer); 100]);
    let (outcome, verifications, _) = judge(&roots, &keys, &targets);
    assert!(matches!(
        outcome,
        Err(SealRefusal::TargetsSignature { valid: 0, .. })
    ));
    assert_eq!(verifications, 2, "the root's and the one signer's");
}

#[test]
fn verification_stops_at_the_threshold() {
    let (first, second) = (key(1), key(2));
    let (a, b, c) = (key(3), key(4), key(5));
    let keys = keys_signed_by(keys_doc(&[&a, &b, &c], 2), |bytes| {
        vec![by(&first, bytes), by(&second, bytes)]
    });
    let targets = targets_signed_by(|bytes| {
        vec![
            bogus(&a),
            by(&b, bytes),
            by(&b, bytes),
            by(&c, bytes),
            by(&a, bytes),
        ]
    });
    let (outcome, verifications, _) = judge(&[root(&first), root(&second)], &keys, &targets);
    let verified = outcome.expect("two of the three signers signed");
    assert_eq!(verified.root, root(&first).id);
    assert_eq!(verified.signers, [id(&b), id(&c)]);
    assert_eq!(verifications, 4, "one root, then a, b and c once each");
}

#[test]
fn a_repeated_valid_signature_counts_once_toward_the_threshold() {
    let (first, a, b) = (key(1), key(3), key(4));
    let keys = keys_signed_by(keys_doc(&[&a, &b], 2), |bytes| vec![by(&first, bytes)]);
    let targets = targets_signed_by(|bytes| vec![by(&a, bytes), by(&a, bytes)]);
    let (outcome, _, _) = judge(&[root(&first)], &keys, &targets);
    assert!(matches!(
        outcome,
        Err(SealRefusal::TargetsSignature { valid: 1, .. })
    ));
}

fn pq_key(seed: u8) -> busbar_crypto::mldsa65::SigningKey {
    busbar_crypto::mldsa65::SigningKey::from_seed(&[seed; busbar_crypto::mldsa65::SEED_LEN])
        .expect("ML-DSA-65 test key")
}

fn pq_release_key(sk: &busbar_crypto::mldsa65::SigningKey) -> ReleaseKey {
    let vk = sk.verifying_key();
    let boxed: Box<[u8; busbar_crypto::mldsa65::PUBLIC_KEY_LEN]> = vk
        .as_bytes()
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .expect("ML-DSA-65 key len");
    ReleaseKey::MlDsa65(boxed)
}

fn pq_id(sk: &busbar_crypto::mldsa65::SigningKey) -> String {
    wire::key_id(&pq_release_key(sk))
}

fn pq_root(name: &str, sk: &busbar_crypto::mldsa65::SigningKey) -> FirstPartyKey {
    FirstPartyKey {
        id: name.to_owned(),
        key: pq_release_key(sk),
    }
}

fn pq_sign_keys(sk: &busbar_crypto::mldsa65::SigningKey, signed_bytes: &[u8]) -> (String, Vec<u8>) {
    let msg = wire::mldsa65_keys_preimage(signed_bytes);
    (pq_id(sk), sk.sign(&msg).expect("ML-DSA-65 keys sign"))
}

fn pq_sign_targets(
    sk: &busbar_crypto::mldsa65::SigningKey,
    signed_bytes: &[u8],
) -> (String, Vec<u8>) {
    let msg = wire::mldsa65_targets_preimage(signed_bytes);
    (pq_id(sk), sk.sign(&msg).expect("ML-DSA-65 targets sign"))
}

fn hybrid_keys_doc(
    classical: &[&SigningKey],
    pq: &[&busbar_crypto::mldsa65::SigningKey],
    threshold: u64,
) -> KeysDoc {
    let mut keys = BTreeMap::new();
    let mut keyids = Vec::new();
    for k in classical {
        let kid = id(k);
        keys.insert(kid.clone(), public(k));
        keyids.push(kid);
    }
    for k in pq {
        let kid = pq_id(k);
        keys.insert(kid.clone(), pq_release_key(k));
        keyids.push(kid);
    }
    KeysDoc {
        version: 1,
        expires: EXPIRES,
        keys,
        roles: BTreeMap::from([(PLUGINS_ROLE.to_owned(), Role { keyids, threshold })]),
        ..KeysDoc::default()
    }
}

#[test]
fn hybrid_classical_and_mldsa65_seal_verifies_wire_roundtrip_and_reports_both_signers() {
    let (c_root, c_signer) = (key(11), key(12));
    let (p_root, p_signer) = (pq_key(21), pq_key(22));
    let roots = [root(&c_root), pq_root("busbar-pq-root", &p_root)];

    let kd = hybrid_keys_doc(&[&c_signer], &[&p_signer], 1);
    let keys_payload = wire::keys_signed(&kd);
    let keys_bytes = wire::canonical(&keys_payload).unwrap();
    let keys_env = wire::write_envelope(
        &keys_payload,
        &[by(&c_root, &keys_bytes), pq_sign_keys(&p_root, &keys_bytes)],
    )
    .unwrap();

    let td = targets_doc();
    let targets_payload = wire::targets_signed(&td);
    let targets_bytes = wire::canonical(&targets_payload).unwrap();
    let targets_env = wire::write_envelope(
        &targets_payload,
        &[
            by(&c_signer, &targets_bytes),
            pq_sign_targets(&p_signer, &targets_bytes),
        ],
    )
    .unwrap();

    let sha256 = "ab".repeat(32);
    let verified = verify_release(
        &roots,
        Seal {
            keys: &keys_env,
            targets: &targets_env,
        },
        Subject {
            name: "fixture",
            version: "1.0.0",
            target: PLUGIN_TARGET,
            sha256: &sha256,
            lib_sha256: &sha256,
        },
        CHECKS,
    )
    .expect("hybrid classical + ML-DSA-65 seal verifies");
    assert_eq!(verified.root, root(&c_root).id);
    assert_eq!(verified.signers, vec![id(&c_signer), pq_id(&p_signer)]);
}

#[test]
fn hybrid_roots_fail_closed_on_missing_bad_or_wrong_domain_root_signatures() {
    let (c_root, c_signer) = (key(31), key(32));
    let (p_root, p_other, p_signer) = (pq_key(41), pq_key(42), pq_key(43));
    let roots = [root(&c_root), pq_root("busbar-pq-root", &p_root)];
    let targets =
        targets_signed_by(|bytes| vec![by(&c_signer, bytes), pq_sign_targets(&p_signer, bytes)]);

    // Missing ML-DSA-65 root signature fails closed.
    let keys_classical_only =
        keys_signed_by(hybrid_keys_doc(&[&c_signer], &[&p_signer], 1), |bytes| {
            vec![by(&c_root, bytes)]
        });
    assert!(matches!(
        judge(&roots, &keys_classical_only, &targets).0,
        Err(SealRefusal::KeysSignature { .. })
    ));

    // Missing classical root signature fails closed.
    let keys_pq_only = keys_signed_by(hybrid_keys_doc(&[&c_signer], &[&p_signer], 1), |bytes| {
        vec![pq_sign_keys(&p_root, bytes)]
    });
    assert!(matches!(
        judge(&roots, &keys_pq_only, &targets).0,
        Err(SealRefusal::KeysSignature { .. })
    ));

    // Wrong ML-DSA-65 root key fails closed.
    let keys_wrong_pq = keys_signed_by(hybrid_keys_doc(&[&c_signer], &[&p_signer], 1), |bytes| {
        let msg = wire::mldsa65_keys_preimage(bytes);
        vec![
            by(&c_root, bytes),
            (pq_id(&p_root), p_other.sign(&msg).unwrap()),
        ]
    });
    assert!(matches!(
        judge(&roots, &keys_wrong_pq, &targets).0,
        Err(SealRefusal::KeysSignature { .. })
    ));

    // Malformed (truncated) ML-DSA-65 root signature fails closed.
    let keys_malformed_pq =
        keys_signed_by(hybrid_keys_doc(&[&c_signer], &[&p_signer], 1), |bytes| {
            vec![by(&c_root, bytes), (pq_id(&p_root), vec![0xaa; 64])]
        });
    assert!(matches!(
        judge(&roots, &keys_malformed_pq, &targets).0,
        Err(SealRefusal::KeysSignature { .. })
    ));

    // Non-domain-separated ML-DSA-65 signature over raw signed_bytes fails closed.
    let keys_raw_domain = keys_signed_by(hybrid_keys_doc(&[&c_signer], &[&p_signer], 1), |bytes| {
        vec![
            by(&c_root, bytes),
            (pq_id(&p_root), p_root.sign(bytes).unwrap()),
        ]
    });
    assert!(matches!(
        judge(&roots, &keys_raw_domain, &targets).0,
        Err(SealRefusal::KeysSignature { .. })
    ));

    // Cross-domain (TargetsDoc domain used on KeysDoc) fails closed.
    let keys_cross_domain =
        keys_signed_by(hybrid_keys_doc(&[&c_signer], &[&p_signer], 1), |bytes| {
            let wrong = wire::mldsa65_targets_preimage(bytes);
            vec![
                by(&c_root, bytes),
                (pq_id(&p_root), p_root.sign(&wrong).unwrap()),
            ]
        });
    assert!(matches!(
        judge(&roots, &keys_cross_domain, &targets).0,
        Err(SealRefusal::KeysSignature { .. })
    ));

    // Tampered KeysDoc payload invalidates both signatures.
    let mut tampered = keys_signed_by(hybrid_keys_doc(&[&c_signer], &[&p_signer], 1), |bytes| {
        vec![by(&c_root, bytes), pq_sign_keys(&p_root, bytes)]
    });
    tampered.signed_bytes.push(b' ');
    assert!(matches!(
        judge(&roots, &tampered, &targets).0,
        Err(SealRefusal::KeysSignature { .. })
    ));
}

#[test]
fn hybrid_roots_fail_closed_on_missing_substituted_revoked_or_wrong_domain_role_pq_signer() {
    let (c_root, c_signer_a, c_signer_b) = (key(51), key(52), key(53));
    let (p_root, p_signer) = (pq_key(61), pq_key(62));
    let roots = [root(&c_root), pq_root("busbar-pq-root", &p_root)];

    // Zero PQ keys in the delegated role: fails closed even when classical threshold is met.
    let keys_no_pq_role = keys_signed_by(
        hybrid_keys_doc(&[&c_signer_a, &c_signer_b], &[], 1),
        |bytes| vec![by(&c_root, bytes), pq_sign_keys(&p_root, bytes)],
    );
    let targets_two_classical =
        targets_signed_by(|bytes| vec![by(&c_signer_a, bytes), by(&c_signer_b, bytes)]);
    assert!(matches!(
        judge(&roots, &keys_no_pq_role, &targets_two_classical).0,
        Err(SealRefusal::TargetsSignature {
            threshold: 1,
            valid: 0,
            ..
        })
    ));

    // PQ key present in role, but targets only signed by classical signers: fails closed.
    let keys_hybrid = keys_signed_by(
        hybrid_keys_doc(&[&c_signer_a, &c_signer_b], &[&p_signer], 1),
        |bytes| vec![by(&c_root, bytes), pq_sign_keys(&p_root, bytes)],
    );
    assert!(matches!(
        judge(&roots, &keys_hybrid, &targets_two_classical).0,
        Err(SealRefusal::TargetsSignature {
            threshold: 1,
            valid: 0,
            ..
        })
    ));

    // Non-domain-separated raw signed_bytes PQ target signature fails closed.
    let targets_raw_domain = targets_signed_by(|bytes| {
        vec![
            by(&c_signer_a, bytes),
            (pq_id(&p_signer), p_signer.sign(bytes).unwrap()),
        ]
    });
    assert!(matches!(
        judge(&roots, &keys_hybrid, &targets_raw_domain).0,
        Err(SealRefusal::TargetsSignature {
            threshold: 1,
            valid: 0,
            ..
        })
    ));

    // Cross-domain (KeysDoc domain used on TargetsDoc) fails closed.
    let targets_cross_domain = targets_signed_by(|bytes| {
        let wrong = wire::mldsa65_keys_preimage(bytes);
        vec![
            by(&c_signer_a, bytes),
            (pq_id(&p_signer), p_signer.sign(&wrong).unwrap()),
        ]
    });
    assert!(matches!(
        judge(&roots, &keys_hybrid, &targets_cross_domain).0,
        Err(SealRefusal::TargetsSignature {
            threshold: 1,
            valid: 0,
            ..
        })
    ));

    // Revoking the only ML-DSA-65 role signer fails closed with SignerRevoked (never drops to classical-only).
    let mut revoked_doc = hybrid_keys_doc(&[&c_signer_a], &[&p_signer], 1);
    revoked_doc.revoked_keyids.insert(pq_id(&p_signer));
    let keys_revoked_pq = keys_signed_by(revoked_doc, |bytes| {
        vec![by(&c_root, bytes), pq_sign_keys(&p_root, bytes)]
    });
    let targets_valid_both =
        targets_signed_by(|bytes| vec![by(&c_signer_a, bytes), pq_sign_targets(&p_signer, bytes)]);
    assert!(matches!(
        judge(&roots, &keys_revoked_pq, &targets_valid_both).0,
        Err(SealRefusal::SignerRevoked { keyids }) if keyids == vec![pq_id(&p_signer)]
    ));
}

#[test]
fn classical_only_roots_keep_unpinned_pre_ceremony_mode_working() {
    let (c_root, c_signer) = (key(71), key(72));
    let keys = keys_signed_by(keys_doc(&[&c_signer], 1), |bytes| vec![by(&c_root, bytes)]);
    let targets = targets_signed_by(|bytes| vec![by(&c_signer, bytes)]);
    let verified = judge(&[root(&c_root)], &keys, &targets)
        .0
        .expect("classical-only seal verifies when no ML-DSA-65 root is pinned");
    assert_eq!(verified.root, root(&c_root).id);
    assert_eq!(verified.signers, vec![id(&c_signer)]);
}
