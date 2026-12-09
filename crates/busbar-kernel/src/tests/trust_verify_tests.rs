// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use serde_json::{json, Value};

use super::*;
use crate::trust::reverify::Policy;
use crate::trust::section::{DeclaredPin, TrustEntry};
use busbar_plugin_sdk::plane as abi_plane;

const PAYLOAD: &[u8] = br#"{"name":"peer","version":"1"}"#;

const KEY_INFO_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32]).expect("an Ed25519 seed")
}

fn key_info(k: &SigningKey) -> String {
    STANDARD.encode([&KEY_INFO_HEAD[..], &k.verifying_key().to_bytes()[..]].concat())
}

fn entry(root_key: Option<String>, root: bool) -> TrustEntry {
    TrustEntry {
        pin: Some(DeclaredPin {
            mechanism: "signature-root".into(),
            root,
            peer_key: false,
            key: root_key,
            fingerprint: None,
        }),
        policy: Policy {
            ttl_ms: 0,
            recovery_backoff_ms: 0,
        },
        approved: Default::default(),
    }
}

fn host() -> KernelServices {
    let s = KernelServices::new();
    ready(s.admit(
        &"inst".into(),
        InstanceFacts {
            trust: vec![
                ("issuer".into(), entry(Some(key_info(&key(1))), true)),
                ("no-root".into(), entry(None, false)),
                ("bad-root".into(), entry(Some("not a key".into()), true)),
            ],
            ..InstanceFacts::default()
        },
    ))
    .unwrap();
    s
}

fn signature(k: &SigningKey, header: &Value, payload: &[u8]) -> Value {
    let protected = URL_SAFE_NO_PAD.encode(header.to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload));
    let sig = k.sign(input.as_bytes());
    json!({ "protected": protected, "signature": URL_SAFE_NO_PAD.encode(sig) })
}

fn eddsa() -> Value {
    json!({ "alg": "EdDSA", "kid": "k1" })
}

/// A native plane's caller as the port adapter builds it (IF §12.14): `name` is the configured
/// instance name the trust book keys off.
fn plane(name: &str) -> busbar_plugin_sdk::host_side::caller::Caller<'_> {
    busbar_plugin_sdk::host_side::caller::Caller {
        plugin: "plane",
        kind: busbar_plugin_sdk::types::KindCode::Plane,
        name,
        instance: 1,
        slot: 0,
        chain: 1,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
        stack: busbar_plugin_sdk::host_side::caller::CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: busbar_plugin_sdk::host_side::caller::InstanceLimits::default(),
    }
}

/// The trust book a native plane's TRUST_VERIFY intent runs on: [`KernelServices::plane_trust_book`]'s
/// book over this kernel's own judge. TRUST_VERIFY reads only the judge's declared root keys, never the
/// decision record, so the record here is left unattached.
fn plane_book(s: &KernelServices) -> crate::trust::plane_book::CoreTrustBook {
    crate::trust::plane_book::CoreTrustBook::new(
        Arc::clone(&s.trust),
        Arc::new(DemotionRecord::new()),
        Arc::new(crate::trust::plane_book::TrustAudit::tracing()),
        crate::store::now_ms,
    )
}

/// A TRUST_VERIFY answer as the plane reads it: the `SIGNED_*` verdict and the `named` member.
struct Verified {
    value: u32,
    named: String,
}

/// TRUST_VERIFY by instance `inst` through the plane's trust book: `sigs` as the document wrote it.
fn verify_as(s: &KernelServices, inst: &str, cp: &str, payload: &[u8], sigs: &[u8]) -> Verified {
    let mut named = String::new();
    let value = plane_book(s).verify(&plane(inst), cp, payload, sigs, &mut named);
    Verified { value, named }
}

fn verify(s: &KernelServices, cp: &str, payload: &[u8], sigs: &Value) -> Verified {
    verify_as(s, "inst", cp, payload, sigs.to_string().as_bytes())
}

fn verdict(st: &Verified) -> (u32, &[u8]) {
    (st.value, st.named.as_bytes())
}

#[test]
fn a_signature_by_the_root_key_verifies() {
    let s = host();
    let sigs = json!([signature(&key(1), &eddsa(), PAYLOAD)]);
    let st = verify(&s, "issuer", PAYLOAD, &sigs);
    assert_eq!(verdict(&st), (abi_plane::SIGNED_VERIFIED, &b""[..]));
}

#[test]
fn a_tampered_signature_is_not_by_the_root() {
    let s = host();
    let mut sig = signature(&key(1), &eddsa(), PAYLOAD);
    let mut raw = URL_SAFE_NO_PAD
        .decode(sig["signature"].as_str().unwrap())
        .unwrap();
    raw[10] ^= 0x01;
    sig["signature"] = Value::String(URL_SAFE_NO_PAD.encode(raw));
    let st = verify(&s, "issuer", PAYLOAD, &json!([sig]));
    assert_eq!(verdict(&st), (abi_plane::SIGNED_NOT_BY_ROOT, &b""[..]));
}

#[test]
fn a_tampered_payload_or_another_key_is_not_by_the_root() {
    let s = host();
    let sigs = json!([signature(&key(1), &eddsa(), PAYLOAD)]);
    let st = verify(&s, "issuer", br#"{"name":"peer","version":"2"}"#, &sigs);
    assert_eq!(st.value, abi_plane::SIGNED_NOT_BY_ROOT);
    let other = json!([signature(&key(2), &eddsa(), PAYLOAD)]);
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &other).value,
        abi_plane::SIGNED_NOT_BY_ROOT
    );
}

#[test]
fn a_second_signature_by_the_root_verifies_and_a_malformed_one_refuses() {
    let s = host();
    let both = json!([
        signature(&key(2), &eddsa(), PAYLOAD),
        signature(&key(1), &eddsa(), PAYLOAD)
    ]);
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &both).value,
        abi_plane::SIGNED_VERIFIED
    );
    let garbage_first = json!([
        { "protected": URL_SAFE_NO_PAD.encode(eddsa().to_string()), "signature": "AAAA" },
        signature(&key(1), &eddsa(), PAYLOAD)
    ]);
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &garbage_first).value,
        abi_plane::SIGNED_MALFORMED_SIGNATURE
    );
}

#[test]
fn the_header_algorithm_only_agrees_with_the_key() {
    let s = host();
    for (header, named) in [
        (json!({ "alg": "none" }), &b"none"[..]),
        (json!({ "alg": "HS256" }), &b"HS256"[..]),
        (json!({ "kid": "k1" }), &b""[..]),
    ] {
        let sigs = json!([signature(&key(1), &header, PAYLOAD)]);
        let st = verify(&s, "issuer", PAYLOAD, &sigs);
        assert_eq!(verdict(&st), (abi_plane::SIGNED_ALGORITHM, named));
    }
}

#[test]
fn a_critical_member_is_refused_by_name() {
    let s = host();
    let crit = json!({ "alg": "EdDSA", "crit": ["b64"], "b64": false });
    let st = verify(
        &s,
        "issuer",
        PAYLOAD,
        &json!([signature(&key(1), &crit, PAYLOAD)]),
    );
    assert_eq!(verdict(&st), (abi_plane::SIGNED_CRITICAL, &b"b64"[..]));
    let empty = json!({ "alg": "EdDSA", "crit": [] });
    let st = verify(
        &s,
        "issuer",
        PAYLOAD,
        &json!([signature(&key(1), &empty, PAYLOAD)]),
    );
    assert_eq!(st.value, abi_plane::SIGNED_MALFORMED_HEADER);
}

#[test]
fn no_signature_too_many_and_malformed_parts_each_answer_their_verdict() {
    let s = host();
    let none = verify_as(&s, "inst", "issuer", PAYLOAD, b"");
    assert_eq!(verdict(&none), (abi_plane::SIGNED_NONE, &b""[..]));
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &json!([])).value,
        abi_plane::SIGNED_NONE
    );
    let one = signature(&key(1), &eddsa(), PAYLOAD);
    let nine = Value::Array(vec![one; 9]);
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &nine).value,
        abi_plane::SIGNED_TOO_MANY
    );
    let not_b64 = json!([{ "protected": "!!", "signature": "AAAA" }]);
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &not_b64).value,
        abi_plane::SIGNED_MALFORMED_HEADER
    );
    let no_protected = json!([{ "signature": "AAAA" }]);
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &no_protected).value,
        abi_plane::SIGNED_MALFORMED_HEADER
    );
    let short = json!([{
        "protected": URL_SAFE_NO_PAD.encode(eddsa().to_string()),
        "signature": URL_SAFE_NO_PAD.encode([0u8; 63])
    }]);
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &short).value,
        abi_plane::SIGNED_MALFORMED_SIGNATURE
    );
}

#[test]
fn a_root_key_that_is_not_a_key_is_malformed_before_anything_else() {
    let s = host();
    let st = verify_as(&s, "inst", "bad-root", PAYLOAD, b"");
    assert_eq!(verdict(&st), (abi_plane::SIGNED_MALFORMED_ROOT, &b""[..]));
}

/// Only a declared root key verifies (IF §8.6, TRUST_VERIFY): a counterparty that declares no root key, a
/// counterparty the instance does not declare and an instance that was never admitted all answer
/// SIGNED_MALFORMED_ROOT (audited `trust_root_missing`), and a signatures document that is not JSON answers
/// SIGNED_MALFORMED_SIGNATURE: the same root signature verifies under none of them, and does under the root.
#[test]
fn only_a_declared_root_key_verifies() {
    let s = host();
    let sigs = json!([signature(&key(1), &eddsa(), PAYLOAD)]).to_string();
    let verdict_of =
        |inst: &str, cp: &str, sigs: &[u8]| verify_as(&s, inst, cp, PAYLOAD, sigs).value;
    assert_eq!(
        verdict_of("inst", "no-root", sigs.as_bytes()),
        abi_plane::SIGNED_MALFORMED_ROOT
    );
    assert_eq!(
        verdict_of("inst", "nobody", sigs.as_bytes()),
        abi_plane::SIGNED_MALFORMED_ROOT
    );
    assert_eq!(
        verdict_of("stranger", "issuer", sigs.as_bytes()),
        abi_plane::SIGNED_MALFORMED_ROOT
    );
    assert_eq!(
        verdict_of("inst", "issuer", b"[{"),
        abi_plane::SIGNED_MALFORMED_SIGNATURE
    );
    assert_eq!(
        verdict_of("inst", "issuer", sigs.as_bytes()),
        abi_plane::SIGNED_VERIFIED
    );
}

#[test]
fn a_malformed_protected_header_is_refused() {
    let s = host();
    for bad in [
        "not base64url!".to_string(),
        URL_SAFE_NO_PAD.encode(b"not json"),
        URL_SAFE_NO_PAD.encode(b"[1,2]"),
        URL_SAFE_NO_PAD.encode(b"\"s\""),
    ] {
        let sigs = json!([{ "protected": bad, "signature": URL_SAFE_NO_PAD.encode([0u8; 64]) }]);
        assert_eq!(
            verify(&s, "issuer", PAYLOAD, &sigs).value,
            abi_plane::SIGNED_MALFORMED_HEADER,
            "header {bad:?} must be refused"
        );
    }
}

#[test]
fn the_protected_header_is_verified_as_received_not_as_we_would_spell_it() {
    let s = host();

    let protected = URL_SAFE_NO_PAD.encode(b"{ \"kid\" : \"vendor\",  \"alg\" : \"EdDSA\" }");
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(PAYLOAD));
    let sig = key(1).sign(input.as_bytes());
    let sigs = json!([{
        "protected": protected,
        "signature": URL_SAFE_NO_PAD.encode(sig)
    }]);
    assert_eq!(
        verdict(&verify(&s, "issuer", PAYLOAD, &sigs)),
        (abi_plane::SIGNED_VERIFIED, &b""[..])
    );
}

#[test]
fn only_a_well_formed_ed25519_key_info_becomes_an_issuer_key() {
    use crate::trust::signed::root_key;
    let k = key(1);
    assert!(root_key(&key_info(&k)).is_ok());
    assert!(root_key(&format!("  {}\n", key_info(&k))).is_ok());

    let raw = STANDARD.encode(k.verifying_key().to_bytes());
    assert_eq!(
        root_key(&raw),
        Err((svc::SIGNED_MALFORMED_ROOT, String::new()))
    );
    for bad in [
        String::new(),
        "not base64".to_string(),
        STANDARD.encode([0u8; 44]),
        STANDARD.encode([0u8; 12]),
    ] {
        assert_eq!(
            root_key(&bad),
            Err((svc::SIGNED_MALFORMED_ROOT, String::new())),
            "issuer key {bad:?} must be refused"
        );
    }
}

#[test]
fn a_rotation_carrying_two_signatures_verifies_under_either_pinned_key_and_no_third() {
    let s = pinned(&[
        ("vendor-2025", key_info(&key(1))),
        ("vendor-2026", key_info(&key(2))),
        ("third", key_info(&key(3))),
    ]);
    let both = json!([
        signature(
            &key(1),
            &json!({ "alg": "EdDSA", "kid": "vendor-2025" }),
            PAYLOAD
        ),
        signature(
            &key(2),
            &json!({ "alg": "EdDSA", "kid": "vendor-2026" }),
            PAYLOAD
        ),
    ]);
    for incoming_or_outgoing in ["vendor-2026", "vendor-2025"] {
        assert_eq!(
            verdict(&verify(&s, incoming_or_outgoing, PAYLOAD, &both)),
            (abi_plane::SIGNED_VERIFIED, &b""[..]),
            "{incoming_or_outgoing}"
        );
    }
    assert_eq!(
        verify(&s, "third", PAYLOAD, &both).value,
        abi_plane::SIGNED_NOT_BY_ROOT
    );
}

const CARD_DOMAIN: &str = "example-plane/card-signing/v1";

fn pinned(roots: &[(&str, String)]) -> KernelServices {
    let s = KernelServices::new();
    ready(
        s.admit(
            &"inst".into(),
            InstanceFacts {
                trust: roots
                    .iter()
                    .map(|(name, root)| ((*name).into(), entry(Some(root.clone()), true)))
                    .collect(),
                ..InstanceFacts::default()
            },
        ),
    )
    .unwrap();
    s
}

fn token_signer(seed: u8) -> crate::governance::signing::TokenSigner {
    crate::governance::signing::TokenSigner::from_secret_bytes(
        &[seed; 32],
        crate::governance::signing::DEFAULT_KID,
    )
}

async fn deployment(seed: u8) -> crate::governance::GovState {
    crate::governance::GovState::new_with_core(
        crate::real_store::core().await,
        None,
        Some(token_signer(seed)),
    )
    .await
    .expect("a native governance book with a signing key")
}

fn card_key(seed: u8) -> String {
    token_signer(seed).subkey_key_info_base64(CARD_DOMAIN)
}

fn busbar_signed(deployment: &crate::governance::GovState, payload: &[u8]) -> Value {
    // The signer appends the signature and then its key id, and answers the signature's length.
    let mut first = Vec::new();
    let sig_len = deployment
        .sign_in_domain(CARD_DOMAIN, b"", &mut first)
        .expect("a signing key");
    let kid = String::from_utf8(first.split_off(sig_len)).expect("a text key id");
    let protected = URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": kid }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload));
    let mut sig = Vec::new();
    let sig_len = deployment
        .sign_in_domain(CARD_DOMAIN, input.as_bytes(), &mut sig)
        .expect("signed");
    sig.truncate(sig_len);
    json!({ "protected": protected, "signature": URL_SAFE_NO_PAD.encode(sig) })
}

#[tokio::test]
async fn a_card_signed_by_a_different_busbar_deployment_does_not_verify_here() {
    let s = pinned(&[("ours", card_key(7))]);
    let ours = json!([busbar_signed(&deployment(7).await, PAYLOAD)]);
    assert_eq!(
        verdict(&verify(&s, "ours", PAYLOAD, &ours)),
        (abi_plane::SIGNED_VERIFIED, &b""[..])
    );
    let theirs = json!([busbar_signed(&deployment(9).await, PAYLOAD)]);
    assert_eq!(
        verify(&s, "ours", PAYLOAD, &theirs).value,
        abi_plane::SIGNED_NOT_BY_ROOT
    );
}

#[tokio::test]
async fn the_card_key_is_not_the_token_key_and_cannot_be_walked_back_to_it() {
    let token = token_signer(7);
    let card_key_pin = STANDARD.decode(card_key(7)).expect("public-key info");
    assert_eq!(&card_key_pin[..12], &KEY_INFO_HEAD[..], "an Ed25519 SPKI");
    assert_ne!(
        &card_key_pin[12..],
        token.verifying_key().to_bytes().as_slice(),
        "THE WHOLE POINT: the card key is not the credential-minting key"
    );
    assert_ne!(
        card_key_pin[12..],
        *token.secret_bytes(),
        "and the derived PUBLIC key must not be the token SECRET either"
    );
    let token_key =
        STANDARD.encode([&KEY_INFO_HEAD[..], &token.verifying_key().to_bytes()[..]].concat());
    let s = pinned(&[("token-key", token_key)]);
    let card = json!([busbar_signed(&deployment(7).await, PAYLOAD)]);
    assert_eq!(
        verify(&s, "token-key", PAYLOAD, &card).value,
        abi_plane::SIGNED_NOT_BY_ROOT,
        "a served card's signature is not the token key's"
    );
}

#[tokio::test]
async fn rotating_the_token_key_rotates_the_card_key_with_it() {
    assert_ne!(card_key(7), card_key(8));
    let s = pinned(&[("before", card_key(7))]);
    let after = json!([busbar_signed(&deployment(8).await, PAYLOAD)]);
    assert_eq!(
        verify(&s, "before", PAYLOAD, &after).value,
        abi_plane::SIGNED_NOT_BY_ROOT
    );
}

fn ready<T>(future: impl std::future::Future<Output = T>) -> T {
    use futures::FutureExt;
    future
        .now_or_never()
        .expect("the pure trust fixture completes in one poll")
}

/// TRUST_VERIFY reads at most 8 signatures: eight by the root verify, a ninth is SIGNED_TOO_MANY.
#[test]
fn eight_signatures_verify_and_a_ninth_is_too_many() {
    assert_eq!(crate::trust::signed::MAX_SIGNATURES, 8);
    let s = host();
    let one = signature(&key(1), &eddsa(), PAYLOAD);
    let eight = Value::Array(vec![one.clone(); 8]);
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &eight).value,
        abi_plane::SIGNED_VERIFIED,
        "eight signatures are read"
    );
    let nine = Value::Array(vec![one; 9]);
    assert_eq!(
        verify(&s, "issuer", PAYLOAD, &nine).value,
        abi_plane::SIGNED_TOO_MANY,
        "a ninth is too many"
    );
}
