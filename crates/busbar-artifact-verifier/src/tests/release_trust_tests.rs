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
