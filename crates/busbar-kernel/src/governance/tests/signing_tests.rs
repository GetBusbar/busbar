// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::json;

fn signer() -> TokenSigner {
    TokenSigner::from_secret_bytes(&[7u8; 32], DEFAULT_KID)
}

fn verifier(s: &TokenSigner) -> TokenVerifier {
    TokenVerifier::single(s.kid(), s.verifying_key())
}

#[test]
fn mint_then_verify_roundtrips() {
    let s = signer();
    let v = verifier(&s);
    let tok = s.mint("vk_abc", 2000, None);
    assert!(tok.starts_with(TOKEN_PREFIX));
    let claims = v.verify(&tok, 1000, None).expect("valid");
    assert_eq!(claims.sub, "vk_abc");
    assert_eq!(claims.exp, 2000);
    assert_eq!(claims.kid, DEFAULT_KID);
}

#[test]
fn audience_bound_token_is_rejected_on_the_plain_verify_path() {
    let s = signer();
    let v = verifier(&s);

    let payload = json::to_vec(&json::json!({
        "sub": "vk_audience",
        "exp": 2000u64,
        "kid": DEFAULT_KID,
        "a": "https://busbar.example.com/ingress"
    }))
    .unwrap();
    let sig = s.key.sign(&payload);
    let token = format!(
        "{TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&payload),
        URL_SAFE_NO_PAD.encode(sig)
    );
    assert!(
        v.verify(&token, 1000, None).is_err(),
        "an audience-bound token must NOT verify on the plain (no-expected-audience) path"
    );
}

#[test]
fn audience_matrix_is_fail_closed() {
    let s = signer();
    let v = verifier(&s);
    let aud = "https://busbar.example.com/ingress";
    let plain = s.mint("vk_abc", 2000, None);
    let via = MintedViaRef {
        issuer: "issuer-a",
        client: "client-1",
    };
    let bound = s.mint_for_audience("vk_abc", 2000, None, aud, Some(via));

    assert!(v.verify(&plain, 1000, None).is_ok(), "plain on plain");
    let claims = v
        .verify(&bound, 1000, Some(aud))
        .expect("matching audience on the audience-checked plane");
    assert_eq!(claims.aud.as_deref(), Some(aud));
    assert_eq!(
        claims.minted_via,
        Some(MintedVia {
            issuer: "issuer-a".into(),
            client: "client-1".into(),
        })
    );

    assert_eq!(
        v.verify(&bound, 1000, None),
        Err(VerifyError::AudienceMismatch),
        "audience-bound token on the plain data plane"
    );
    assert_eq!(
        v.verify(&plain, 1000, Some(aud)),
        Err(VerifyError::AudienceMismatch),
        "plain token on an audience-checked ingress"
    );
    assert_eq!(
        v.verify(&bound, 1000, Some("https://other.example.com/ingress")),
        Err(VerifyError::AudienceMismatch),
        "different audience URI"
    );
}

#[test]
fn legacy_token_without_audience_still_verifies_on_the_data_plane() {
    let s = signer();
    let v = verifier(&s);

    let payload = json::to_vec(&json::json!({
        "sub": "vk_old",
        "exp": 2000u64,
        "kid": DEFAULT_KID
    }))
    .unwrap();
    let sig = s.key.sign(&payload);
    let token = format!(
        "{TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&payload),
        URL_SAFE_NO_PAD.encode(sig)
    );
    let claims = v.verify(&token, 1000, None).expect("legacy token verifies");
    assert_eq!(claims.aud, None);
    assert_eq!(claims.minted_via, None);
}

/// A token signed with the retired `cid` claim still verifies, and core reads no client out of it.
#[test]
fn a_retired_cid_claim_is_carried_by_no_field() {
    let s = signer();
    let v = verifier(&s);
    let payload = json::to_vec(&json::json!({
        "sub": "vk_old",
        "exp": 2000u64,
        "kid": DEFAULT_KID,
        "cid": "client-1"
    }))
    .unwrap();
    let sig = s.key.sign(&payload);
    let token = format!(
        "{TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&payload),
        URL_SAFE_NO_PAD.encode(sig)
    );
    let claims = v.verify(&token, 1000, None).expect("the token verifies");
    assert_eq!(claims.minted_via, None);
}

#[test]
fn expired_token_rejected() {
    let s = signer();
    let v = verifier(&s);
    let tok = s.mint("vk_abc", 1000, None);
    assert_eq!(v.verify(&tok, 1000, None), Err(VerifyError::Expired));
    assert_eq!(v.verify(&tok, 1001, None), Err(VerifyError::Expired));
    assert!(v.verify(&tok, 999, None).is_ok());
}

#[test]
fn tampered_token_rejected() {
    let s = signer();
    let v = verifier(&s);
    let tok = s.mint("vk_abc", 2000, None);

    let body = tok.strip_prefix(TOKEN_PREFIX).unwrap();
    let (payload, sig) = body.split_once('.').unwrap();
    let mut p = payload.to_string();
    let last = p.pop().unwrap();
    p.push(if last == 'A' { 'B' } else { 'A' });
    let tampered = format!("{TOKEN_PREFIX}{p}.{sig}");
    assert!(matches!(
        v.verify(&tampered, 1000, None),
        Err(VerifyError::BadSignature) | Err(VerifyError::Malformed)
    ));
}

#[test]
fn token_fails_after_rotation() {
    let key_a = TokenSigner::from_secret_bytes(&[1u8; 32], DEFAULT_KID);
    let tok = key_a.mint("vk_abc", 2000, None);

    let key_b_same_kid = TokenSigner::from_secret_bytes(&[2u8; 32], DEFAULT_KID);
    let v_b = verifier(&key_b_same_kid);
    assert_eq!(v_b.verify(&tok, 1000, None), Err(VerifyError::BadSignature));

    let key_c = TokenSigner::from_secret_bytes(&[3u8; 32], "k2");
    let v_c = verifier(&key_c);
    assert_eq!(v_c.verify(&tok, 1000, None), Err(VerifyError::UnknownKid));
}

#[test]
fn malformed_tokens_rejected() {
    let s = signer();
    let v = verifier(&s);
    for bad in [
        "not-a-token",
        "bbk_onlyonesegment",
        "bbk_%%%.%%%",
        "bbk_YWJj.YWJj",
    ] {
        assert!(
            matches!(
                v.verify(bad, 1000, None),
                Err(VerifyError::Malformed) | Err(VerifyError::BadSignature)
            ),
            "must reject: {bad}"
        );
    }
}

#[test]
fn generated_key_persists_and_reloads() {
    let s = TokenSigner::generate(DEFAULT_KID).unwrap();
    let bytes = s.secret_bytes();
    let reloaded = TokenSigner::from_secret_bytes(bytes, DEFAULT_KID);
    let tok = s.mint("vk_x", 2000, None);

    let v = TokenVerifier::single(DEFAULT_KID, reloaded.verifying_key());
    assert!(v.verify(&tok, 1000, None).is_ok());
}

/// ENGINE-IDENTITY-PROOF: the engine identity key is a function of the signing secret alone, is
/// neither the token key nor any plane subkey (not even one named like its label), and signs the
/// statement it is given under the public half it answers.
#[test]
fn engine_identity_key_derives_from_the_signing_secret_alone() {
    let s = signer();
    let (public, signature) = s.sign_engine_identity(b"statement");
    let again = TokenSigner::from_secret_bytes(&[7u8; 32], "another-kid");
    assert_eq!(
        again.sign_engine_identity(b"other").0,
        public,
        "the identity depends on the secret, not the kid or the statement"
    );
    let expected = SigningKey::from_seed(&engine_identity_seed(&[7u8; 32]))
        .unwrap()
        .verifying_key();
    assert_eq!(expected.to_bytes(), public);
    assert!(expected.verify_strict(b"statement", &signature).is_ok());
    assert!(expected.verify_strict(b"statemenT", &signature).is_err());
    assert_ne!(s.verifying_key().to_bytes(), public, "not the token key");
    for domain in ["busbar/engine-identity/v1", "busbar-engine-identity/v1", ""] {
        let subkey = SigningKey::from_seed(&s.derived_subkey_seed(domain))
            .unwrap()
            .verifying_key();
        assert_ne!(subkey.to_bytes(), public, "plane domain {domain:?}");
    }
    assert_ne!(
        TokenSigner::from_secret_bytes(&[8u8; 32], DEFAULT_KID)
            .sign_engine_identity(b"statement")
            .0,
        public,
        "rotating the signing key changes the identity"
    );
}

#[test]
fn signer_debug_redacts_key() {
    let s = signer();
    let dbg = format!("{s:?}");
    assert!(dbg.contains("redacted"));
    assert!(!dbg.contains(&hex::encode([7u8; 32])));
}

#[test]
fn subkey_seed_derives_the_exact_pinned_bytes() {
    for (secret, domain, expected) in [
        (
            [0u8; 32],
            "",
            "0b1c0a2d5c88dd84043ada4280656292b0b97260f89b9c099deebdae4dc24a6b",
        ),
        (
            [0u8; 32],
            "example-plane/artifact-signing/v1",
            "3cf3dfab725d686c8ac91dd7361d5ff5183344693a20487d1ebe653b6ae7a72d",
        ),
        (
            [7u8; 32],
            "example-plane/artifact-signing/v1",
            "9d170779b08994af289bd84634a3151cf69a1e39b370900ed165c612522c7894",
        ),
        (
            [7u8; 32],
            "some/other/purpose/v1",
            "c7e527e9bd89ac13380f2853fbebf85eed87f4bba9f8d76302d91268abd68fec",
        ),
        (
            [0xffu8; 32],
            "",
            "77bf96146778130445d006dea40df5f2e76e92ed2f78df2b7d7ea167f7be51b1",
        ),
    ] {
        assert_eq!(
            hex::encode(subkey_seed(&secret, domain)),
            expected,
            "the derived subkey seed CHANGED for domain {domain:?} — every deployment's subkeys \
             just rotated silently"
        );
    }

    let mut counting = [0u8; 32];
    for (i, b) in counting.iter_mut().enumerate() {
        *b = i as u8;
    }
    assert_eq!(
        hex::encode(subkey_seed(&counting, "dømain/✓/v1")),
        "a8d12c9765387d05e5147563df692d7b66b582e26d8879be61a74db65cad6bd2"
    );
}

#[test]
fn derived_subkey_seed_is_the_free_function_over_the_root_secret() {
    let s = signer();
    assert_eq!(
        hex::encode(s.derived_subkey_seed("example-plane/artifact-signing/v1")),
        "9d170779b08994af289bd84634a3151cf69a1e39b370900ed165c612522c7894",
        "a plane subkey derived off this signer must be byte-identical across the move"
    );
    assert_eq!(
        s.derived_subkey_seed("example-plane/artifact-signing/v1"),
        subkey_seed(s.secret_bytes(), "example-plane/artifact-signing/v1"),
        "the method must be exactly the free function over the root secret, with no second path"
    );
}

/// WASTE-PLANES W4: a domain subkey is derived once per (key material, domain), not per signature.
/// A same-kid rotation (new secret, `DEFAULT_KID` kept) is a new signer and derives afresh.
#[test]
fn subkey_derived_once_per_key_and_domain() {
    const DOMAIN: &str = "agents/card-signing/v1";
    let derivations = || SUBKEY_DERIVATIONS.with(std::cell::Cell::get);
    let before = derivations();

    let old = TokenSigner::from_secret_bytes(&[7u8; 32], DEFAULT_KID);
    let old_vk = SigningKey::from_seed(&old.derived_subkey_seed(DOMAIN))
        .unwrap()
        .verifying_key();
    let old_spki = old.subkey_key_info_base64(DOMAIN);
    for i in 0u32..1_000 {
        let input = i.to_le_bytes();
        let sig = &old.sign_with_subkey(DOMAIN, &input);
        assert!(
            old_vk.verify_strict(&input, sig).is_ok(),
            "signature {i} verifies"
        );
    }

    let new = TokenSigner::from_secret_bytes(&[9u8; 32], DEFAULT_KID);
    assert_eq!(old.kid(), new.kid(), "same-kid rotation");
    let new_spki = new.subkey_key_info_base64(DOMAIN);
    assert_ne!(
        old_spki, new_spki,
        "key material changed under the same kid"
    );
    let new_vk = SigningKey::from_seed(&new.derived_subkey_seed(DOMAIN))
        .unwrap()
        .verifying_key();
    for i in 0u32..1_000 {
        let input = i.to_le_bytes();
        let sig = &new.sign_with_subkey(DOMAIN, &input);
        assert!(
            new_vk.verify_strict(&input, sig).is_ok(),
            "signature {i} verifies"
        );
        assert!(
            old_vk.verify_strict(&input, sig).is_err(),
            "not under the old key"
        );
    }
    // The cached key signs exactly as a fresh derivation does.
    let fresh = SigningKey::from_seed(&new.derived_subkey_seed(DOMAIN)).unwrap();
    assert_eq!(new.sign_with_subkey(DOMAIN, b"x"), fresh.sign(b"x"));

    assert_eq!(
        derivations() - before,
        2,
        "one derivation per (key, domain); dev derives once per signature"
    );
}

/// Concurrent first signs on one domain: no deadlock, every signature verifies, and the cache ends
/// with one entry for the domain.
#[test]
fn concurrent_subkey_cache_holds_one_entry_per_domain() {
    const DOMAIN: &str = "agents/card-signing/v1";
    let s = std::sync::Arc::new(TokenSigner::from_secret_bytes(&[3u8; 32], DEFAULT_KID));
    let vk = SigningKey::from_seed(&s.derived_subkey_seed(DOMAIN))
        .unwrap()
        .verifying_key();
    let threads: Vec<_> = (0..8u32)
        .map(|t| {
            let s = std::sync::Arc::clone(&s);
            std::thread::spawn(move || {
                for i in 0..1_000u32 {
                    let input = [t.to_le_bytes(), i.to_le_bytes()].concat();
                    let sig = &s.sign_with_subkey(DOMAIN, &input);
                    assert!(vk.verify_strict(&input, sig).is_ok());
                }
            })
        })
        .collect();
    for t in threads {
        t.join().expect("signer thread");
    }
    assert_eq!(s.subkeys.read().unwrap().len(), 1);
}

/// Whether `v` is held where it is wiped on drop: core's one fixed-size wiping type, `SecureArray`.
fn held_wiped<T>(_: &T) -> bool {
    std::mem::needs_drop::<T>()
        && std::any::type_name::<T>().contains("busbar_contract::secure::SecureArray<32>")
}

/// SA-5: `secret_bytes` lends the signer's own seed (wiped when the key drops); it hands out no
/// copy of the root signing secret.
#[test]
fn secret_bytes_lends_the_signers_own_seed_and_makes_no_copy() {
    fn lends<T: AsRef<[u8]>>(v: T, seed: &[u8; 32]) -> bool {
        std::ptr::eq(v.as_ref().as_ptr(), seed.as_ptr())
    }
    let s = signer();
    assert!(
        lends(s.secret_bytes(), s.key.seed()),
        "secret_bytes must borrow the key's seed, not copy it"
    );
}

/// SA-7: the parsed `auth.signing_key` and every verify-only secret are held in the wiping type.
#[test]
fn signing_and_verify_only_secrets_are_held_wiped() {
    let raw = crate::preflight::parse_signing_secret(&[7u8; 32]).expect("raw 32 bytes");
    assert!(
        held_wiped(&raw),
        "a raw signing secret is parsed into SecureArray"
    );
    let hex = crate::preflight::parse_signing_secret(hex::encode([7u8; 32]).as_bytes())
        .expect("64 hex characters");
    assert!(
        held_wiped(&hex),
        "a hex signing secret is parsed into SecureArray"
    );
    let keys = crate::governance::SigningKeys::from(signer());
    let element = std::any::type_name_of_val(&keys.verify_only);
    assert!(
        element.contains("busbar_contract::secure::SecureArray<32>"),
        "verify-only secrets are held as SecureArray, not {element}"
    );
}

/// SA-5 P1: the seeds derived from the root signing secret (a plane's subkey seed, the engine
/// identity seed) are returned in the wiping type, never as a plain array a caller can keep.
#[test]
fn derived_subkey_and_engine_identity_seeds_are_returned_wiped() {
    let s = signer();
    assert!(
        held_wiped(&s.derived_subkey_seed("example-plane/artifact-signing/v1")),
        "derived_subkey_seed returns SecureArray"
    );
    assert!(
        held_wiped(&subkey_seed(
            &[7u8; 32],
            "example-plane/artifact-signing/v1"
        )),
        "subkey_seed returns SecureArray"
    );
    assert!(
        held_wiped(&engine_identity_seed(&[7u8; 32])),
        "engine_identity_seed returns SecureArray"
    );
}

/// A signer caches at most 8 domain subkeys: the first 8 domains derive once and are then cached; a 9th is
/// derived on every call and never cached.
#[test]
fn max_signing_domains_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_SIGNING_DOMAINS, 8);
    let derivations = || SUBKEY_DERIVATIONS.with(std::cell::Cell::get);
    let s = signer();
    let start = derivations();
    for round in 0..2usize {
        for i in 0..8usize {
            s.sign_with_subkey(&format!("domain-{i}"), b"input");
            let expect = if round == 0 { i + 1 } else { 8 };
            assert_eq!(derivations() - start, expect, "domain {i}");
        }
    }
    assert_eq!(derivations() - start, 8, "eight domains, each derived once");
    s.sign_with_subkey("domain-8", b"input");
    assert_eq!(derivations() - start, 9, "the ninth domain derives");
    s.sign_with_subkey("domain-8", b"input");
    assert_eq!(
        derivations() - start,
        10,
        "and derives again: it is not cached"
    );
    s.sign_with_subkey("domain-0", b"input");
    assert_eq!(
        derivations() - start,
        10,
        "a cached domain still does not derive"
    );
}
