// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::governance::signing::{self, TokenSigner, TokenVerifier, VerifyError, DEFAULT_KID};
use busbar_contract::json;

const SECRET: [u8; 32] = [7u8; 32];
const OLD_SECRET: [u8; 32] = [9u8; 32];
const IAT: u64 = 1_000;
const EXP: u64 = 2_000;

fn keyset() -> DelegateKeyset {
    DelegateKeyset::new(&SECRET, &[]).expect("keyset")
}

fn scopes() -> DelegateScopes {
    let mut sc = DelegateScopes::new();
    sc.insert(String::from("pools"), vec![String::from("pool-a")]);
    sc.insert(
        String::from("agents"),
        vec![String::from("agent-1"), String::from("agent-2")],
    );
    sc
}

fn mint_req<'a>(sc: &'a DelegateScopes, ch: &'a [ChainLink]) -> DelegateMint<'a> {
    DelegateMint {
        sub: "vk_root",
        g: Some("gen-1"),
        ch,
        sc,
        a: None,
        iat: IAT,
        exp: EXP,
        c: Some(5_000_000),
        via: None,
    }
}

fn mint(ks: &DelegateKeyset) -> MintedDelegate {
    let sc = scopes();
    ks.mint(&mint_req(&sc, &[])).expect("mint")
}

/// `prefix` + base64url(payload) + `.` + base64url(signature by `key`).
fn signed(key: &SigningKey, prefix: &str, claims: &json::Value) -> String {
    crate::cold::governance::state::signing_token(key, prefix, claims)
}

/// The claims of a well-formed delegate under `ks`'s current key, as a JSON value to edit.
fn claims_value(ks: &DelegateKeyset) -> json::Value {
    let j = ks.new_token_id("vk_root", None, EXP).expect("id");
    json::json!({
        "v": 1u64,
        "sub": "vk_root",
        "j": j,
        "sc": { "pools": ["pool-a"] },
        "iat": IAT,
        "exp": EXP,
        "kid": ks.current_kid(),
    })
}

fn payload_of(token: &str) -> Vec<u8> {
    let body = token.split_once('_').expect("prefix").1;
    let payload = body.split_once('.').expect("two segments").0;
    URL_SAFE_NO_PAD.decode(payload).expect("base64url")
}

#[test]
fn mint_then_verify_roundtrips_and_the_wire_is_the_claims() {
    let ks = keyset();
    let minted = mint(&ks);
    assert!(minted.token.starts_with(DELEGATE_TOKEN_PREFIX));
    assert!(minted.id.starts_with(DELEGATE_ID_PREFIX));
    assert_eq!(minted.exp, EXP);
    let claims = ks.verify(&minted.token, IAT, None).expect("verifies");
    assert_eq!(
        claims,
        DelegateClaims {
            v: 1,
            sub: String::from("vk_root"),
            g: Some(String::from("gen-1")),
            j: minted.id.clone(),
            ch: Vec::new(),
            sc: scopes(),
            a: None,
            iat: IAT,
            exp: EXP,
            c: Some(5_000_000),
            kid: String::from(ks.current_kid()),
            via: None,
        }
    );
    // What the signer writes is exactly what serializing the claims writes: the borrowed wire
    // struct and the decoded struct cannot drift apart.
    assert_eq!(
        payload_of(&minted.token),
        json::to_vec(&claims).expect("claims serialize")
    );
    // The token never shows in Debug.
    assert!(!format!("{minted:?}").contains(minted.token.as_str()));
}

#[test]
fn kid_is_d_and_16_hex_of_the_public_key_digest() {
    let ks = keyset();
    let public = delegate_signing_key(&SECRET).verifying_key().to_bytes();
    let digest = crate::hashing::Sha256::digest(public);
    let kid = ks.current_kid();
    assert_eq!(kid.len(), 17);
    assert_eq!(&kid[..1], "d");
    assert_eq!(&kid[1..], hex::encode(&digest[..8]));
    let other = DelegateKeyset::new(&OLD_SECRET, &[]).expect("keyset");
    assert_ne!(
        other.current_kid(),
        kid,
        "a new signing secret has a new kid"
    );
}

#[test]
fn delegate_token_is_malformed_to_the_stored_key_verifier() {
    let ks = keyset();
    let root = TokenSigner::from_secret_bytes(&SECRET, DEFAULT_KID);
    let stored = TokenVerifier::single(root.kid(), root.verifying_key());
    let minted = mint(&ks);
    assert_eq!(
        stored.verify(&minted.token, IAT, None),
        Err(VerifyError::Malformed)
    );
    assert_eq!(
        stored.verify(&minted.token, IAT, Some("https://x.example")),
        Err(VerifyError::Malformed)
    );
}

#[test]
fn stored_key_token_is_refused_by_the_delegate_verifier() {
    let ks = keyset();
    let root = TokenSigner::from_secret_bytes(&SECRET, DEFAULT_KID);
    let stored = root.mint("vk_root", EXP, Some("gen-1"));
    assert_eq!(
        ks.verify(&stored, IAT, None),
        Err(DelegateVerifyError::Malformed)
    );
}

#[test]
fn swapping_the_prefix_fails_the_signature() {
    let ks = keyset();
    let root = TokenSigner::from_secret_bytes(&SECRET, DEFAULT_KID);

    // bbd_ -> bbk_: even a stored verifier that maps the delegate kid to the root key refuses it.
    let minted = mint(&ks);
    let as_stored = minted
        .token
        .replacen(DELEGATE_TOKEN_PREFIX, signing::TOKEN_PREFIX, 1);
    let stored = TokenVerifier::single(ks.current_kid(), root.verifying_key());
    assert_eq!(
        stored.verify(&as_stored, IAT, None),
        Err(VerifyError::BadSignature)
    );

    // bbk_ -> bbd_: delegate-shaped claims signed by the root (stored-key) key do not verify.
    let root_key = SigningKey::from_seed(&SECRET).expect("seed");
    let forged = signed(&root_key, DELEGATE_TOKEN_PREFIX, &claims_value(&ks));
    assert_eq!(
        ks.verify(&forged, IAT, None),
        Err(DelegateVerifyError::BadSignature)
    );
}

#[test]
fn an_unknown_claim_is_refused() {
    let ks = keyset();
    let key = delegate_signing_key(&SECRET);

    let good = signed(&key, DELEGATE_TOKEN_PREFIX, &claims_value(&ks));
    ks.verify(&good, IAT, None)
        .expect("the unedited claims verify");

    let mut extra = claims_value(&ks);
    extra["admin"] = json::json!(true);
    let token = signed(&key, DELEGATE_TOKEN_PREFIX, &extra);
    assert_eq!(
        ks.verify(&token, IAT, None),
        Err(DelegateVerifyError::Malformed)
    );

    let mut nested = claims_value(&ks);
    let ancestor = ks.new_token_id("vk_root", None, EXP).expect("id");
    nested["ch"] = json::json!([{ "j": ancestor, "x": 1u64 }]);
    let token = signed(&key, DELEGATE_TOKEN_PREFIX, &nested);
    assert_eq!(
        ks.verify(&token, IAT, None),
        Err(DelegateVerifyError::Malformed)
    );
}

#[test]
fn a_version_other_than_1_is_refused() {
    let ks = keyset();
    let key = delegate_signing_key(&SECRET);
    for v in [0u64, 2] {
        let mut claims = claims_value(&ks);
        claims["v"] = json::json!(v);
        let token = signed(&key, DELEGATE_TOKEN_PREFIX, &claims);
        assert_eq!(
            ks.verify(&token, IAT, None),
            Err(DelegateVerifyError::UnsupportedVersion),
            "v = {v}"
        );
    }
}

#[test]
fn a_plane_signing_domain_named_like_the_delegate_label_cannot_forge() {
    let ks = keyset();
    let root = TokenSigner::from_secret_bytes(&SECRET, DEFAULT_KID);
    let domain = "busbar/delegate/v1";
    let claims = claims_value(&ks);
    let payload = json::to_vec(&claims).expect("serialize");
    let sig = root.sign_with_subkey(domain, &payload);
    let mut token = String::from(DELEGATE_TOKEN_PREFIX);
    URL_SAFE_NO_PAD.encode_string(&payload, &mut token);
    token.push('.');
    URL_SAFE_NO_PAD.encode_string(sig, &mut token);
    assert_eq!(
        ks.verify(&token, IAT, None),
        Err(DelegateVerifyError::BadSignature)
    );
    let subkey = SigningKey::from_seed(&root.derived_subkey_seed(domain)).expect("seed");
    assert_ne!(
        subkey.verifying_key(),
        delegate_signing_key(&SECRET).verifying_key()
    );
}

#[test]
fn an_old_key_verifies_only_while_it_is_verify_only() {
    let old = DelegateKeyset::new(&OLD_SECRET, &[]).expect("old");
    let minted = mint(&old);

    let rotating = DelegateKeyset::new(&SECRET, &[OLD_SECRET]).expect("rotating");
    let claims = rotating
        .verify(&minted.token, IAT, None)
        .expect("an old-key token verifies while the old key is verify-only");
    assert_eq!(claims.kid, old.current_kid());
    assert!(rotating.token_id_belongs_to(&minted.id, "vk_root"));

    // Minting uses the current key only.
    let fresh = mint(&rotating);
    let fresh_claims = rotating.verify(&fresh.token, IAT, None).expect("verifies");
    assert_eq!(fresh_claims.kid, rotating.current_kid());
    assert_ne!(fresh_claims.kid, old.current_kid());
    assert_eq!(
        old.verify(&fresh.token, IAT, None),
        Err(DelegateVerifyError::UnknownKid)
    );

    let rotated = DelegateKeyset::new(&SECRET, &[]).expect("rotated");
    assert_eq!(
        rotated.verify(&minted.token, IAT, None),
        Err(DelegateVerifyError::UnknownKid)
    );
    assert!(!rotated.token_id_belongs_to(&minted.id, "vk_root"));
}

#[test]
fn an_expired_token_is_refused() {
    let ks = keyset();
    let minted = mint(&ks);
    ks.verify(&minted.token, EXP - 1, None)
        .expect("valid one second before exp");
    assert_eq!(
        ks.verify(&minted.token, EXP, None),
        Err(DelegateVerifyError::Expired)
    );
    assert_eq!(
        ks.verify(&minted.token, EXP + 1, None),
        Err(DelegateVerifyError::Expired)
    );
}

#[test]
fn the_audience_must_match_the_boundary() {
    let ks = keyset();
    let sc = scopes();
    let aud = "https://api.example.com/a";
    let bound = ks
        .mint(&DelegateMint {
            a: Some(aud),
            ..mint_req(&sc, &[])
        })
        .expect("mint");
    assert!(ks.verify(&bound.token, IAT, Some(aud)).is_ok());
    assert_eq!(
        ks.verify(&bound.token, IAT, None),
        Err(DelegateVerifyError::AudienceMismatch)
    );
    assert_eq!(
        ks.verify(&bound.token, IAT, Some("https://api.example.com/b")),
        Err(DelegateVerifyError::AudienceMismatch)
    );
    let plain = mint(&ks);
    assert_eq!(
        ks.verify(&plain.token, IAT, Some(aud)),
        Err(DelegateVerifyError::AudienceMismatch)
    );
}

/// A2 section 10: a `bbd_` caller bound to X reaches the delegate surface when X is one of the
/// issuer's protected resources, and no other unbound route.
#[test]
fn the_delegate_surface_rule_admits_a_protected_audience_only() {
    let ks = keyset();
    let sc = scopes();
    let aud = "https://api.example.com/a";
    let bound = ks
        .mint(&DelegateMint {
            a: Some(aud),
            ..mint_req(&sc, &[])
        })
        .expect("mint");
    let protects = |candidate: &str| candidate == aud;
    let nothing = |_: &str| false;
    assert!(ks
        .verify_for(
            &bound.token,
            IAT,
            signing::AudienceRule::Protected(&protects)
        )
        .is_ok());
    assert_eq!(
        ks.verify_for(
            &bound.token,
            IAT,
            signing::AudienceRule::Protected(&nothing)
        ),
        Err(DelegateVerifyError::AudienceMismatch)
    );
    assert_eq!(
        ks.verify_for(&bound.token, IAT, signing::AudienceRule::Exact(None)),
        Err(DelegateVerifyError::AudienceMismatch)
    );
    let plain = mint(&ks);
    assert!(ks
        .verify_for(
            &plain.token,
            IAT,
            signing::AudienceRule::Protected(&nothing)
        )
        .is_ok());
}

#[test]
fn the_id_check_refuses_another_sub_and_an_altered_exp() {
    let ks = keyset();
    let id = ks.new_token_id("vk_root", None, EXP).expect("id");
    assert_eq!(token_id_exp(&id), Some(EXP));
    assert!(ks.token_id_belongs_to(&id, "vk_root"));
    assert!(!ks.token_id_belongs_to(&id, "vk_other"));

    let mut raw = decode_token_id(&id).expect("an id");
    raw[..ID_EXP_LEN].copy_from_slice(&(EXP + 3_600).to_be_bytes());
    let mut altered = String::from(DELEGATE_ID_PREFIX);
    URL_SAFE_NO_PAD.encode_string(raw, &mut altered);
    assert_eq!(token_id_exp(&altered), Some(EXP + 3_600));
    assert!(!ks.token_id_belongs_to(&altered, "vk_root"));

    let stranger = DelegateKeyset::new(&OLD_SECRET, &[]).expect("other fleet");
    assert!(!stranger.token_id_belongs_to(&id, "vk_root"));

    for junk in ["", "dt_", "dt_short", "vk_root", "bbd_x.y"] {
        assert_eq!(token_id_exp(junk), None, "{junk:?}");
        assert!(!ks.token_id_belongs_to(junk, "vk_root"), "{junk:?}");
    }
    assert_ne!(
        ks.new_token_id("vk_root", None, EXP).expect("id"),
        id,
        "each id draws fresh random bytes"
    );
}

#[test]
fn the_token_id_states_the_token_expiry() {
    let ks = keyset();
    let minted = mint(&ks);
    assert_eq!(token_id_exp(&minted.id), Some(EXP));
    assert!(ks.token_id_belongs_to(&minted.id, "vk_root"));

    // Signed claims whose j states another expiry are refused.
    let key = delegate_signing_key(&SECRET);
    let mut claims = claims_value(&ks);
    claims["j"] = json::json!(ks.new_token_id("vk_root", None, EXP + 1).expect("id"));
    let token = signed(&key, DELEGATE_TOKEN_PREFIX, &claims);
    assert_eq!(
        ks.verify(&token, IAT, None),
        Err(DelegateVerifyError::InvalidClaims)
    );
}

#[test]
fn a_token_over_4096_bytes_is_refused_at_mint() {
    let ks = keyset();
    let mut sc = DelegateScopes::new();
    sc.insert(
        String::from("pools"),
        (0..200)
            .map(|i| format!("pool-with-a-long-name-{i:04}"))
            .collect(),
    );
    assert_eq!(
        ks.mint(&mint_req(&sc, &[])).map(|m| m.exp),
        Err(DelegateMintError::TooLarge)
    );
}

#[test]
fn mint_refuses_claims_that_break_the_format() {
    let ks = keyset();
    let sc = scopes();
    let link = || ChainLink {
        j: ks.new_token_id("vk_root", None, EXP).expect("id"),
        c: None,
    };
    let three = [link(), link(), link()];
    let two = [link(), link()];
    let zero_ceiling_link = [ChainLink {
        c: Some(0),
        ..link()
    }];
    let not_an_id = [ChainLink {
        j: String::from("vk_root"),
        c: None,
    }];
    let empty = DelegateScopes::new();
    let mut empty_kind = scopes();
    empty_kind.insert(String::from("pools"), Vec::new());

    let refused = [
        mint_req(&empty, &[]),
        mint_req(&empty_kind, &[]),
        mint_req(&sc, &three),
        mint_req(&sc, &zero_ceiling_link),
        mint_req(&sc, &not_an_id),
        DelegateMint {
            c: Some(0),
            ..mint_req(&sc, &[])
        },
        DelegateMint {
            exp: IAT,
            ..mint_req(&sc, &[])
        },
    ];
    for (i, req) in refused.iter().enumerate() {
        assert_eq!(
            ks.mint(req).map(|m| m.exp),
            Err(DelegateMintError::InvalidClaims),
            "case {i}"
        );
    }

    let chained = ks.mint(&mint_req(&sc, &two)).expect("two ancestors mint");
    let claims = ks.verify(&chained.token, IAT, None).expect("verifies");
    assert_eq!(claims.ch, two);
}

#[test]
fn signed_claims_that_break_the_format_are_refused() {
    let ks = keyset();
    let key = delegate_signing_key(&SECRET);
    let ancestor = || ks.new_token_id("vk_root", None, EXP).expect("id");
    let edits: [(&str, json::Value); 4] = [
        ("sc", json::json!({})),
        ("sc", json::json!({ "pools": [] })),
        ("c", json::json!(0u64)),
        (
            "ch",
            json::json!([{ "j": ancestor() }, { "j": ancestor() }, { "j": ancestor() }]),
        ),
    ];
    for (field, value) in edits {
        let mut claims = claims_value(&ks);
        claims[field] = value;
        let token = signed(&key, DELEGATE_TOKEN_PREFIX, &claims);
        assert_eq!(
            ks.verify(&token, IAT, None),
            Err(DelegateVerifyError::InvalidClaims),
            "{field}"
        );
    }
}

#[test]
fn a_tampered_payload_fails_the_signature() {
    let ks = keyset();
    let minted = mint(&ks);
    let mut claims: json::Value = json::parse(&payload_of(&minted.token)).expect("payload is json");
    claims["sub"] = json::json!("vk_someone_else");
    let payload = json::to_vec(&claims).expect("serialize");
    let sig = minted.token.rsplit_once('.').expect("signature").1;
    let mut token = String::from(DELEGATE_TOKEN_PREFIX);
    URL_SAFE_NO_PAD.encode_string(&payload, &mut token);
    token.push('.');
    token.push_str(sig);
    assert_eq!(
        ks.verify(&token, IAT, None),
        Err(DelegateVerifyError::BadSignature)
    );
}

#[test]
fn a_verify_only_key_equal_to_the_current_one_adds_nothing() {
    let ks = DelegateKeyset::new(&SECRET, &[SECRET, OLD_SECRET, OLD_SECRET]).expect("keyset");
    assert_eq!(ks.keys.len(), 2);
    assert_eq!(ks.current_kid(), keyset().current_kid());
}

/// A child delegate minted from `parent` (its link appended to `ch`, as the mint service does).
fn child_of(ks: &DelegateKeyset, sc: &DelegateScopes, parent: &MintedDelegate) -> MintedDelegate {
    let ch = [ChainLink {
        j: parent.id.clone(),
        c: None,
    }];
    ks.mint(&mint_req(sc, &ch)).expect("child mint")
}

#[test]
fn the_minted_by_check_refuses_a_parent_and_a_sibling_id_for_a_child_caller() {
    let ks = keyset();
    let sc = scopes();
    let parent = mint(&ks);
    let uncle = mint(&ks);
    let child = child_of(&ks, &sc, &parent);
    let sibling = child_of(&ks, &sc, &parent);
    let grandchild = child_of(&ks, &sc, &child);

    // A stored key minted the parent and the uncle; the parent minted both children.
    assert!(ks.token_id_minted_by(&parent.id, "vk_root", None));
    assert!(ks.token_id_minted_by(&uncle.id, "vk_root", None));
    assert!(ks.token_id_minted_by(&child.id, "vk_root", Some(parent.id.as_str())));
    assert!(ks.token_id_minted_by(&sibling.id, "vk_root", Some(parent.id.as_str())));
    assert!(ks.token_id_minted_by(&grandchild.id, "vk_root", Some(child.id.as_str())));

    // The child caller reads its parent's id and its sibling's in its own lineage; neither was
    // minted by it, nor is the uncle's.
    for other in [&parent.id, &sibling.id, &uncle.id] {
        assert!(
            !ks.token_id_minted_by(other, "vk_root", Some(child.id.as_str())),
            "{other}"
        );
    }
    // A child is not the stored key's own mint, and the root of another tree minted nothing here.
    assert!(!ks.token_id_minted_by(&child.id, "vk_root", None));
    assert!(!ks.token_id_minted_by(&child.id, "vk_other", Some(parent.id.as_str())));

    // Every id in the tree is still minted for the root, so the stored key can revoke any of them.
    for id in [
        &parent.id,
        &uncle.id,
        &child.id,
        &sibling.id,
        &grandchild.id,
    ] {
        assert!(ks.token_id_belongs_to(id, "vk_root"), "{id}");
        assert!(!ks.token_id_belongs_to(id, "vk_other"), "{id}");
    }

    // An altered expiry breaks the lineage check too.
    let mut raw = decode_token_id(&child.id).expect("an id");
    raw[..ID_EXP_LEN].copy_from_slice(&(EXP + 3_600).to_be_bytes());
    let mut altered = String::from(DELEGATE_ID_PREFIX);
    URL_SAFE_NO_PAD.encode_string(raw, &mut altered);
    assert!(!ks.token_id_minted_by(&altered, "vk_root", Some(parent.id.as_str())));
    assert!(!ks.token_id_belongs_to(&altered, "vk_root"));
}

#[test]
fn a_wildcard_an_empty_kind_and_an_empty_item_are_refused_at_mint_and_verify() {
    let ks = keyset();
    let key = delegate_signing_key(&SECRET);
    let one = |kind: &str, item: &str| {
        let mut sc = DelegateScopes::new();
        sc.insert(String::from(kind), vec![String::from(item)]);
        sc
    };
    let cases = [one("pools", "*"), one("", "pool-a"), one("pools", "")];
    for sc in &cases {
        assert_eq!(
            ks.mint(&mint_req(sc, &[])).map(|m| m.exp),
            Err(DelegateMintError::InvalidClaims),
            "mint {sc:?}"
        );
        let mut claims = claims_value(&ks);
        claims["sc"] = json::to_value(sc).expect("scopes serialize");
        let token = signed(&key, DELEGATE_TOKEN_PREFIX, &claims);
        assert_eq!(
            ks.verify(&token, IAT, None),
            Err(DelegateVerifyError::InvalidClaims),
            "verify {sc:?}"
        );
    }
    // A wildcard among explicit items is refused as well.
    let mut mixed = scopes();
    mixed.insert(
        String::from("pools"),
        vec![String::from("pool-a"), String::from("*")],
    );
    assert_eq!(
        ks.mint(&mint_req(&mixed, &[])).map(|m| m.exp),
        Err(DelegateMintError::InvalidClaims)
    );
}

#[test]
fn a_token_over_4096_bytes_is_refused_by_the_verifier_before_any_decode() {
    let ks = keyset();
    let key = delegate_signing_key(&SECRET);
    let mut claims = claims_value(&ks);
    let items: Vec<String> = (0..200)
        .map(|i| format!("pool-with-a-long-name-{i:04}"))
        .collect();
    claims["sc"] = json::json!({ "pools": items });
    let token = signed(&key, DELEGATE_TOKEN_PREFIX, &claims);
    assert!(token.len() > MAX_DELEGATE_TOKEN_BYTES);
    assert_eq!(
        ks.verify(&token, IAT, None),
        Err(DelegateVerifyError::TooLarge)
    );
    // Oversize junk is refused by length alone, never decoded.
    let junk = format!(
        "{DELEGATE_TOKEN_PREFIX}{}",
        "!".repeat(MAX_DELEGATE_TOKEN_BYTES)
    );
    assert_eq!(
        ks.verify(&junk, IAT, None),
        Err(DelegateVerifyError::TooLarge)
    );
}

#[test]
fn a_token_issued_after_now_is_refused() {
    // The stored-key verifier allows no clock skew (it judges exp on this node's clock with none),
    // so a delegate issued later than this node's now is refused.
    let ks = keyset();
    let minted = mint(&ks);
    ks.verify(&minted.token, IAT, None)
        .expect("valid from its iat");
    assert_eq!(
        ks.verify(&minted.token, IAT - 1, None),
        Err(DelegateVerifyError::NotYetIssued)
    );
}

#[test]
fn an_ancestor_that_expires_before_the_token_is_refused() {
    let ks = keyset();
    let key = delegate_signing_key(&SECRET);
    let sc = scopes();
    let short = [ChainLink {
        j: ks.new_token_id("vk_root", None, EXP - 1).expect("id"),
        c: None,
    }];
    assert_eq!(
        ks.mint(&mint_req(&sc, &short)).map(|m| m.exp),
        Err(DelegateMintError::InvalidClaims)
    );
    let mut claims = claims_value(&ks);
    claims["ch"] = json::json!([{ "j": short[0].j.clone() }]);
    let token = signed(&key, DELEGATE_TOKEN_PREFIX, &claims);
    assert_eq!(
        ks.verify(&token, IAT, None),
        Err(DelegateVerifyError::InvalidClaims)
    );
    // An ancestor that outlives the token, or ends with it, is fine.
    let same = [ChainLink {
        j: ks.new_token_id("vk_root", None, EXP).expect("id"),
        c: None,
    }];
    ks.mint(&mint_req(&sc, &same))
        .expect("an ancestor ending with the token mints");
}

/// A delegated token names at most 2 ancestors: a chain of 2 mints, a chain of 3 is refused.
#[test]
fn max_delegate_chain_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_DELEGATE_CHAIN, 2);
    let ks = keyset();
    let sc = scopes();
    let chain = |n: usize| -> Vec<ChainLink> {
        (0..n)
            .map(|_| ChainLink {
                j: ks
                    .new_token_id("vk_root", None, EXP)
                    .expect("an ancestor id"),
                c: None,
            })
            .collect()
    };
    for n in 0..=2 {
        let ch = chain(n);
        assert!(ks.mint(&mint_req(&sc, &ch)).is_ok(), "{n} ancestors");
    }
    let ch = chain(3);
    assert_eq!(
        ks.mint(&mint_req(&sc, &ch)).map(|m| m.exp),
        Err(DelegateMintError::InvalidClaims),
        "3 ancestors"
    );
}
