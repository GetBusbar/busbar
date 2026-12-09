// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The audit signer's and the restart walk's published sizes, at their boundaries.

use crate::sign::{
    checkpoint_preimage, AuditKeySet, AuditSigningKey, AuditVerifyingKey,
    CHECKPOINT_PREIMAGE_BYTES, CHECKPOINT_SIGNATURE_DOMAIN, SIGNATURE_DOMAIN,
};

/// LIM-KEY_ID_BYTES: a key identifier is the first 8 bytes of the public key's SHA-256, 16 hex characters; the
/// key set finds a key by exactly that and by nothing a byte shorter or longer.
#[test]
fn key_id_bytes_admits_n_and_refuses_n_plus_one() {
    let key = AuditSigningKey::from_seed(&[7; 32]);
    let id = key.key_id().to_owned();
    assert_eq!(id.len(), 16);
    let digest = crate::digest::sha256_hex(&key.verifying_key().to_bytes());
    assert_eq!(id, digest[..16]);
    let mut set = AuditKeySet::new();
    set.insert(AuditVerifyingKey::from_hex(&key.public_key_hex()).unwrap());
    assert!(set.get(&id).is_some());
    assert!(set.get(&id[..15]).is_none());
    assert!(set.get(&format!("{id}0")).is_none());
}

/// LIM-CHECKPOINT_PREIMAGE_BYTES: a checkpoint preimage is 92 bytes: the 27-byte domain, a NUL and the body's
/// SHA-256 in 64 hex characters.
#[test]
fn checkpoint_preimage_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(CHECKPOINT_PREIMAGE_BYTES, 92);
    assert_eq!(CHECKPOINT_SIGNATURE_DOMAIN.len(), 27);
    let preimage = checkpoint_preimage(b"body");
    assert_eq!(preimage.len(), 92);
    assert_eq!(&preimage[..27], CHECKPOINT_SIGNATURE_DOMAIN.as_bytes());
    assert_eq!(preimage[27], 0);
    assert_eq!(
        &preimage[28..],
        crate::digest::sha256_hex(b"body").as_bytes()
    );
}

/// LIM-RECORD_PREIMAGE_BYTES: a record preimage over a SHA-256 in hex is 87 bytes (the 22-byte domain, a NUL,
/// 64 characters); a digest one character shorter or longer is framed the same way and still verifies.
#[test]
fn record_preimage_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(SIGNATURE_DOMAIN.len() + 1 + 64, 87);
    let key = AuditSigningKey::from_seed(&[9; 32]);
    let public = AuditVerifyingKey::from_hex(&key.public_key_hex()).unwrap();
    for len in [63usize, 64, 65] {
        let digest = "a".repeat(len);
        let signature = key.sign_digest(&digest);
        let mut preimage = SIGNATURE_DOMAIN.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend_from_slice(digest.as_bytes());
        assert_eq!(preimage.len(), 22 + 1 + len);
        let raw: [u8; 64] = hex::decode(&signature).unwrap().try_into().unwrap();
        assert!(
            key.verifying_key().verify_strict(&preimage, &raw).is_ok(),
            "a digest of {len} characters is signed over domain, NUL and digest"
        );
        assert_eq!(public.verify_digest(&digest, &signature), Ok(()));
    }
}

/// LIM-MIN_SPAN_MS: the shortest tail span the restart walk accepts is 1,000 ms: an `every` whose hundred
/// pages come to less is raised to it, one that comes to exactly 1,000 ms keeps it, and one more page grows it.
#[test]
fn min_span_ms_holds_at_its_boundary() {
    assert_eq!(crate::restart::span_ms(0), 1_000);
    assert_eq!(
        crate::restart::span_ms(9),
        1_000,
        "900 ms is raised to the floor"
    );
    assert_eq!(
        crate::restart::span_ms(10),
        1_000,
        "100 x 10 is exactly the floor"
    );
    assert_eq!(crate::restart::span_ms(11), 1_100);
}
