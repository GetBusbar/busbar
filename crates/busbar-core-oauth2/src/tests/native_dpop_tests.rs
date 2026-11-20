// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The RFC 9449 proof presented with a sender-constrained token at a route of this deployment,
//! judged by the issuer for the URL the request was received at (`Issuer::prove`, and the seam's
//! `judge`, which answers the same judgement as one verdict): each field wrong is refused for its
//! own reason, and only a whole proof for this request, this token and this token's key is
//! proven, once.

use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use busbar_contract::crypto::ecdsa_p256;
use busbar_contract::json::{json, JsonValueTrait as _, Value};
use busbar_kernel::issuer::seam::IssuerVerdict;
use oauth_as::store::Storage as _;

use crate::config::OauthAsCfg;
use crate::issuer::{ProofAt, ProofRefused, ProofVerdict};
use crate::testkit::{Serving, PUBLIC_URL as ISSUER, RESOURCE};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

static JTI: AtomicU64 = AtomicU64::new(0);

fn jti() -> String {
    format!("jti-{}-{}", now(), JTI.fetch_add(1, Ordering::Relaxed))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs()
}

fn ath(token: &str) -> String {
    B64.encode(busbar_contract::crypto::sha256(token.as_bytes()))
}

/// A client's P-256 proof key.
struct Key {
    pair: ecdsa_p256::KeyPair,
}

impl Key {
    fn new() -> Self {
        let pkcs8 = ecdsa_p256::generate_pkcs8().expect("generate a P-256 key");
        Self {
            pair: ecdsa_p256::from_pkcs8(&pkcs8).expect("load the key just generated"),
        }
    }

    fn public_json(&self) -> Value {
        let point = &self.pair.public_key();
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": B64.encode(&point[1..33]),
            "y": B64.encode(&point[33..65]),
        })
    }

    fn sign(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let sig = self.pair.sign_fixed(input.as_bytes()).expect("sign");
        format!("{input}.{}", B64.encode(sig))
    }

    fn header(&self) -> Value {
        json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": self.public_json() })
    }

    /// A proof for one request, with a fresh `jti`.
    fn proof(&self, htm: &str, htu: &str, ath: Option<&str>, iat: u64) -> String {
        let mut claims = json!({ "jti": jti(), "htm": htm, "htu": htu, "iat": iat });
        if let Some(ath) = ath {
            claims["ath"] = json!(ath);
        }
        self.sign(&self.header(), &claims)
    }
}

async fn plane() -> Serving {
    let config = OauthAsCfg {
        default_grant: vec!["read".into()],
        ..Default::default()
    };
    let issuer = Serving::over(Some(&config), crate::testkit::memory_store().await).await;
    crate::testkit::register_client(&issuer).await;
    issuer
}

/// An access token for [`RESOURCE`]: bound to `key` (RFC 9449 s5: the token request carried its
/// proof) or, with none, an ordinary bearer.
async fn token(plane: &crate::issuer::Issuer, key: Option<&Key>) -> String {
    let proof = key.map(|key| key.proof("POST", &format!("{ISSUER}/token"), None, now()));
    crate::testkit::code_token(plane, Some(RESOURCE), proof.as_deref()).await
}

/// One `POST` to [`RESOURCE`] presenting `token` with `proof`.
async fn judged(plane: &crate::issuer::Issuer, token: &str, proof: &str) -> ProofVerdict {
    plane
        .prove(ProofAt {
            method: "POST",
            htu: RESOURCE,
            token,
            proof,
        })
        .await
}

/// Core's one question about `token` presented under the `DPoP` scheme with `proof`, for
/// `method url`.
async fn judged_whole(
    issuer: &Serving,
    method: &str,
    url: &str,
    token: &str,
    proof: &str,
) -> IssuerVerdict {
    let authorization = format!("DPoP {token}");
    issuer
        .judge(
            method,
            url,
            &[("authorization", authorization.as_str()), ("dpop", proof)],
        )
        .await
}

fn refused(reason: ProofRefused) -> ProofVerdict {
    ProofVerdict::Refused(reason)
}

#[tokio::test]
async fn a_whole_proof_for_this_request_is_proven() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    assert!(
        busbar_kernel::auth::dpop::is_dpop_bound(&access),
        "a token request that carried a proof mints a token bound to its key"
    );
    let proof = key.proof("POST", RESOURCE, Some(&ath(&access)), now());
    assert_eq!(judged(&plane, &access, &proof).await, ProofVerdict::Proven);
    // RFC 3986 s6.2.2.1: scheme and host compare without case; a query or a fragment in the
    // claimed `htu` is ignored (RFC 9449 s4.3 (9)).
    let relaxed = key.proof(
        "POST",
        "HTTPS://GW.EXAMPLE.COM/resource/a?cursor=1#top",
        Some(&ath(&access)),
        now(),
    );
    assert_eq!(
        judged(&plane, &access, &relaxed).await,
        ProofVerdict::Proven
    );
}

#[tokio::test]
async fn a_proof_is_spent_by_its_first_use() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    let proof = key.proof("POST", RESOURCE, Some(&ath(&access)), now());
    assert_eq!(judged(&plane, &access, &proof).await, ProofVerdict::Proven);
    assert_eq!(
        judged(&plane, &access, &proof).await,
        refused(ProofRefused::Replayed),
        "the same jti under the same key is never proven twice"
    );
    // Core's one question and the proof's own judgement spend one store: a proof proven by
    // either is spent for both.
    let htu = format!("{ISSUER}/stats");
    let other = key.proof("GET", &htu, Some(&ath(&access)), now());
    assert!(matches!(
        judged_whole(&plane, "GET", &htu, &access, &other).await,
        IssuerVerdict::Live(issued) if issued.bound
    ));
    assert_eq!(
        plane
            .prove(ProofAt {
                method: "GET",
                htu: &htu,
                token: &access,
                proof: &other,
            })
            .await,
        refused(ProofRefused::Replayed)
    );
}

#[tokio::test]
async fn a_proof_for_another_method_is_refused() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    for htm in ["GET", "post", "DELETE"] {
        let proof = key.proof(htm, RESOURCE, Some(&ath(&access)), now());
        assert_eq!(
            judged(&plane, &access, &proof).await,
            refused(ProofRefused::Method),
            "htm {htm}: RFC 9110 s9.1 methods are case sensitive"
        );
    }
}

#[tokio::test]
async fn a_proof_for_another_url_is_refused() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    for htu in [
        "https://gw.example.com/resource/a/",
        "https://gw.example.com/RESOURCE/a",
        "https://gw.example.com/other",
        "http://gw.example.com/resource/a",
        "https://gw.example.com:8443/resource/a",
        "https://evil.example.com/resource/a",
        "https://as.example.com/resource/a",
        "/resource/a",
    ] {
        let proof = key.proof("POST", htu, Some(&ath(&access)), now());
        assert_eq!(
            judged(&plane, &access, &proof).await,
            refused(ProofRefused::Uri),
            "htu {htu}"
        );
    }
}

#[tokio::test]
async fn a_proof_outside_the_iat_window_is_refused() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    // The window is the one the door always used: the library's own two constants.
    let age = oauth_as::dpop::MAX_PROOF_AGE.as_secs();
    let ahead = oauth_as::dpop::CLOCK_SKEW_LEEWAY.as_secs();
    for iat in [now() - age - 5, now() - 3600, now() + ahead + 30, 0] {
        let proof = key.proof("POST", RESOURCE, Some(&ath(&access)), iat);
        assert_eq!(
            judged(&plane, &access, &proof).await,
            refused(ProofRefused::Stale),
            "iat {iat}"
        );
    }
    let absent = key.sign(
        &key.header(),
        &json!({ "jti": jti(), "htm": "POST", "htu": RESOURCE, "ath": ath(&access) }),
    );
    assert_eq!(
        judged(&plane, &access, &absent).await,
        refused(ProofRefused::Stale)
    );
    for iat in [now() - age + 30, now() + ahead - 30] {
        let proof = key.proof("POST", RESOURCE, Some(&ath(&access)), iat);
        assert_eq!(
            judged(&plane, &access, &proof).await,
            ProofVerdict::Proven,
            "iat {iat} is inside the window"
        );
    }
}

#[tokio::test]
async fn a_proof_without_a_usable_jti_is_refused() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    for jti in [json!(null), json!(""), json!(7)] {
        let mut claims = json!({
            "htm": "POST", "htu": RESOURCE, "iat": now(), "ath": ath(&access),
        });
        if !jti.is_null() {
            claims["jti"] = jti.clone();
        }
        let proof = key.sign(&key.header(), &claims);
        assert_eq!(
            judged(&plane, &access, &proof).await,
            refused(ProofRefused::Jti),
            "jti {jti}: a proof that cannot be remembered can be sent again"
        );
    }
}

#[tokio::test]
async fn a_proof_for_another_access_token_is_refused() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    // The same key's other token: both carry this key's thumbprint, only `ath` tells them apart.
    let other = token(&plane, Some(&key)).await;
    for claimed in [Some(ath(&other)), Some(ath("another-token")), None] {
        let proof = key.proof("POST", RESOURCE, claimed.as_deref(), now());
        assert_eq!(
            judged(&plane, &access, &proof).await,
            refused(ProofRefused::AccessTokenHash),
            "ath {claimed:?}"
        );
    }
}

#[tokio::test]
async fn a_proof_under_another_key_is_refused() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    // A thief holding the token signs a perfectly good proof with a key of its own.
    let stranger = Key::new();
    let proof = stranger.proof("POST", RESOURCE, Some(&ath(&access)), now());
    assert_eq!(
        judged(&plane, &access, &proof).await,
        refused(ProofRefused::KeyBinding),
        "the proof key's thumbprint is not the token's cnf.jkt"
    );
    // The thief names the owner's key in the header and signs with its own.
    let forged = stranger.sign(
        &key.header(),
        &json!({
            "jti": jti(), "htm": "POST", "htu": RESOURCE, "iat": now(), "ath": ath(&access),
        }),
    );
    assert_eq!(
        judged(&plane, &access, &forged).await,
        refused(ProofRefused::Signature)
    );
}

#[tokio::test]
async fn an_unbound_token_is_never_proven() {
    let plane = plane().await;
    let key = Key::new();
    let bearer = token(&plane, None).await;
    assert!(!busbar_kernel::auth::dpop::is_dpop_bound(&bearer));
    let proof = key.proof("POST", RESOURCE, Some(&ath(&bearer)), now());
    assert_eq!(
        judged(&plane, &bearer, &proof).await,
        refused(ProofRefused::KeyBinding),
        "a bearer token gains nothing from the DPoP scheme: it names no key to prove"
    );
}

#[tokio::test]
async fn a_symmetric_or_absent_algorithm_is_refused() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    let claims = json!({
        "jti": jti(), "htm": "POST", "htu": RESOURCE, "iat": now(), "ath": ath(&access),
    });
    for alg in ["HS256", "HS384", "HS512", "none", "RS256", "EdDSA"] {
        let proof = key.sign(
            &json!({ "typ": "dpop+jwt", "alg": alg, "jwk": key.public_json() }),
            &claims,
        );
        assert_eq!(
            judged(&plane, &access, &proof).await,
            refused(ProofRefused::Algorithm),
            "alg {alg}: only ES256 and PS256 prove possession here"
        );
    }
    // A MAC key offered as the proof key, under the name of an algorithm that is allowed.
    let oct = key.sign(
        &json!({
            "typ": "dpop+jwt", "alg": "ES256",
            "jwk": { "kty": "oct", "k": "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0" },
        }),
        &claims,
    );
    assert_eq!(
        judged(&plane, &access, &oct).await,
        refused(ProofRefused::ProofKey)
    );
}

#[tokio::test]
async fn a_jwt_that_is_not_a_proof_is_refused() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    let claims = json!({
        "jti": jti(), "htm": "POST", "htu": RESOURCE, "iat": now(), "ath": ath(&access),
    });
    for typ in [
        json!("JWT"),
        json!("at+jwt"),
        json!("DPOP+JWT"),
        json!(null),
    ] {
        let mut header = json!({ "alg": "ES256", "jwk": key.public_json() });
        if !typ.is_null() {
            header["typ"] = typ.clone();
        }
        assert_eq!(
            judged(&plane, &access, &key.sign(&header, &claims)).await,
            refused(ProofRefused::NotAProof),
            "typ {typ}"
        );
    }
    let no_key = key.sign(&json!({ "typ": "dpop+jwt", "alg": "ES256" }), &claims);
    assert_eq!(
        judged(&plane, &access, &no_key).await,
        refused(ProofRefused::ProofKey)
    );
    let long = "x".repeat(5000);
    for garbage in ["", "not-a-proof", "a.b.c", long.as_str(), access.as_str()] {
        assert!(
            matches!(
                judged(&plane, &access, garbage).await,
                ProofVerdict::Refused(_)
            ),
            "{} bytes are not a proof",
            garbage.len()
        );
    }
}

#[tokio::test]
async fn a_token_its_issuer_no_longer_holds_is_refused_with_a_good_proof() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    plane
        .server()
        .store()
        .delete_token(&access)
        .await
        .expect("revocation removes the record");
    let proof = key.proof("POST", RESOURCE, Some(&ath(&access)), now());
    assert_eq!(
        judged(&plane, &access, &proof).await,
        refused(ProofRefused::NotHeld)
    );
    // A refused presentation spends nothing: a proof is spent only by being proven.
    let held = token(&plane, Some(&key)).await;
    let proof = key.proof("POST", RESOURCE, Some(&ath(&held)), now());
    assert_eq!(
        plane
            .prove(ProofAt {
                method: "POST",
                htu: "https://gw.example.com/other",
                token: &held,
                proof: &proof,
            })
            .await,
        refused(ProofRefused::Uri)
    );
    assert_eq!(judged(&plane, &held, &proof).await, ProofVerdict::Proven);
}

#[tokio::test]
async fn the_judge_proves_a_bound_token_once_and_only_with_its_proof() {
    let plane = plane().await;
    let key = Key::new();
    let access = token(&plane, Some(&key)).await;
    let url = format!("{ISSUER}/stats");
    let good = key.proof("GET", &url, Some(&ath(&access)), now());
    assert!(matches!(
        judged_whole(&plane, "GET", &url, &access, &good).await,
        IssuerVerdict::Live(issued) if issued.bound && issued.audience == RESOURCE
    ));
    assert_eq!(
        judged_whole(&plane, "GET", &url, &access, &good).await,
        IssuerVerdict::Dead,
        "single use, as before"
    );
    let elsewhere = key.proof("GET", RESOURCE, Some(&ath(&access)), now());
    assert_eq!(
        judged_whole(&plane, "GET", &url, &access, &elsewhere).await,
        IssuerVerdict::Dead
    );
    let bearer = format!("Bearer {access}");
    assert_eq!(
        plane
            .judge("GET", &url, &[("authorization", bearer.as_str())])
            .await,
        IssuerVerdict::Dead,
        "a bound token presented as a bearer, with no proof, is dead"
    );
    let unbound = token(&plane, None).await;
    let proof = key.proof("GET", &url, Some(&ath(&unbound)), now());
    assert_eq!(
        judged_whole(&plane, "GET", &url, &unbound, &proof).await,
        IssuerVerdict::Dead,
        "an unbound token under the DPoP scheme is dead"
    );
}
