// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PD-ERR1: the delegate surface answers each mint refusal with its documented status and stable
//! `BUSBAR-NNNN` code. Each refusal is produced by the real mint service (`GovState::mint_delegate`)
//! over the in-tree store and rendered by the route's own answer ([`super::mint_refused`],
//! [`super::mint_refused_signer`]), as `POST /auth/delegate` renders it.

use super::*;
use crate::governance::current_credential::VerifiedKeyAuthority;
use crate::governance::delegate_mint::DelegatedMintPolicy;
use crate::governance::delegate_token::{DelegateKeyset, DelegateScopes, MAX_DELEGATE_TOKEN_BYTES};
use crate::governance::mint_policy::MintPolicy;
use crate::governance::signing::{TokenSigner, DEFAULT_KID};
use crate::governance::{GovState, NewKeySpec};
use busbar_contract::records::ScopeRef;

const NOW: u64 = 1_000_000;
const END: u64 = NOW + 86_400;
const TERM: &str = "pderr1";
const KIND: &str = "pderr1_tool";
const LABEL: (&str, &str) = ("pderr1-delegate", "yes");
const SECRET: [u8; 32] = [9; 32];

fn keyset() -> DelegateKeyset {
    DelegateKeyset::new(&SECRET, &[]).expect("delegate keyset")
}

/// `delegated_mint` enabled for keys labelled [`LABEL`].
fn enabled() -> MintPolicy {
    MintPolicy {
        delegated: Some(DelegatedMintPolicy {
            instances: Default::default(),
            principals: crate::config::DelegatedPrincipalsCfg {
                labels: std::collections::BTreeMap::from([(LABEL.0.into(), LABEL.1.into())]),
                ..Default::default()
            },
            max_ttl_secs: 900,
            max_depth: 1,
            require_ceiling: false,
            max_ceiling_micros: None,
            rate_max: 10,
            rate_window_secs: 60,
        }),
        ..Default::default()
    }
}

async fn governance(signer: bool) -> GovState {
    crate::plane_grants::grant::declare_root_term(TERM, [KIND]);
    GovState::new_with_core(
        crate::real_store::core().await,
        None,
        signer.then(|| TokenSigner::from_secret_bytes(&SECRET, DEFAULT_KID)),
    )
    .await
    .expect("governance over the in-tree store")
}

/// A stored delegator key granted `items` of [`KIND`] and its verified authority.
async fn delegator(gov: &GovState, items: &[String]) -> VerifiedKeyAuthority {
    let (_, token) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "pderr1-delegator".into(),
                plane_scopes: Some(
                    items
                        .iter()
                        .map(|value| ScopeRef {
                            kind: KIND.into(),
                            value: value.clone(),
                        })
                        .collect(),
                ),
                labels: std::collections::BTreeMap::from([(LABEL.0.into(), LABEL.1.into())]),
                ..Default::default()
            },
            END,
            NOW,
        )
        .await
        .expect("mint the delegator key");
    gov.verify_token_authority(token.expose(&crate::seal::lend()), NOW, None)
        .expect("the delegator key verifies")
}

fn direct(authority: &VerifiedKeyAuthority, sender_constrained: bool) -> MintCaller<'_> {
    MintCaller {
        authority: Some(authority),
        origin: CallerOrigin::Direct,
        sender_constrained,
        via: None,
    }
}

fn ask(items: &[String]) -> DelegateRequest {
    DelegateRequest {
        scopes: DelegateScopes::from([(KIND.to_string(), items.to_vec())]),
        ttl_secs: 300,
        ..Default::default()
    }
}

/// The route's answer: its status and its body text.
async fn rendered(response: Response) -> (StatusCode, String) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("the refusal body reads");
    (
        status,
        String::from_utf8(bytes.to_vec()).expect("a UTF-8 body"),
    )
}

/// The documented refusal body: the stable code and the refused rule.
fn body(diag: &Diagnostic, error: &str) -> String {
    format!(r#"{{"code":"{}","error":"{error}"}}"#, diag.banner())
}

/// BUSBAR-4049: a sender-constrained presentation is refused a plain bearer delegate: 403 with the
/// code in the body.
#[tokio::test]
async fn err_busbar_4049_sender_constrained_mint_answers_403_with_the_code() {
    let gov = governance(true).await;
    let items = vec!["a".to_string()];
    let proof = delegator(&gov, &items).await;
    let refusal = gov
        .mint_delegate(
            &keyset(),
            &enabled(),
            &direct(&proof, true),
            &ask(&items),
            NOW,
        )
        .map(|_| ())
        .expect_err("a sender-constrained presentation is refused");
    assert_eq!(refusal, MintRefusal::SenderConstrained);
    let (status, text) = rendered(mint_refused(refusal)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        crate::diagnostics::DELEGATE_SENDER_CONSTRAINED
            .banner()
            .to_string(),
        "BUSBAR-4049"
    );
    assert_eq!(
        text,
        body(
            &crate::diagnostics::DELEGATE_SENDER_CONSTRAINED,
            "sender-constrained presentation"
        )
    );
}

/// BUSBAR-4050: a key whose linked identity-provider subject is held (an offboarding hold of its
/// provider) mints nothing: 403 with the code in the body.
#[tokio::test]
async fn err_busbar_4050_held_subject_mint_answers_403_with_the_code() {
    const SUBJECT: &str = "pderr1-held-subject";
    const PROVIDER: &str = "pderr1-corp";
    let gov = governance(true).await;
    let (_, token) = gov
        .issue_self(SUBJECT, PROVIDER, None, END, NOW)
        .await
        .expect("a self-serve key linked to the subject");
    let proof = gov
        .verify_token_authority(&token, NOW, None)
        .expect("the linked key verifies");
    // The provider's offboarding hold of the subject, as the generation builder publishes it.
    crate::holds::publish(Some(std::sync::Arc::new(crate::holds::Published::new(
        crate::directory::Holds::for_test(vec![(
            4050,
            vec![crate::directory::HoldSet::for_test(&[SUBJECT])],
        )]),
        std::collections::HashMap::from([(Box::<str>::from(PROVIDER), 4050u64)]),
    ))));
    let minted = gov
        .mint_delegate(
            &keyset(),
            &enabled(),
            &direct(&proof, false),
            &ask(&["a".to_string()]),
            NOW,
        )
        .map(|_| ());
    crate::holds::publish(None);
    let refusal = minted.expect_err("a held subject's key is refused");
    assert_eq!(refusal, MintRefusal::SubjectHeld);
    let (status, text) = rendered(mint_refused(refusal)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        crate::diagnostics::DELEGATE_SUBJECT_HELD
            .banner()
            .to_string(),
        "BUSBAR-4050"
    );
    assert_eq!(
        text,
        body(&crate::diagnostics::DELEGATE_SUBJECT_HELD, "subject held")
    );
}

/// BUSBAR-4057: a delegate whose encoded token would exceed `MAX_DELEGATE_TOKEN_BYTES` is not
/// minted: 413 with the code in the body.
#[tokio::test]
async fn err_busbar_4057_oversized_delegate_answers_413_with_the_code() {
    let gov = governance(true).await;
    let items: Vec<String> = (0..48)
        .map(|i| format!("{i:03}-{}", "x".repeat(96)))
        .collect();
    assert!(
        items.iter().map(String::len).sum::<usize>() > MAX_DELEGATE_TOKEN_BYTES,
        "the asked scopes alone pass the token bound"
    );
    let proof = delegator(&gov, &items).await;
    let refusal = gov
        .mint_delegate(
            &keyset(),
            &enabled(),
            &direct(&proof, false),
            &ask(&items),
            NOW,
        )
        .map(|_| ())
        .expect_err("an oversized delegate is refused");
    assert_eq!(refusal, MintRefusal::TooLarge);
    let (status, text) = rendered(mint_refused(refusal)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        crate::diagnostics::DELEGATE_TOKEN_TOO_LARGE
            .banner()
            .to_string(),
        "BUSBAR-4057"
    );
    assert_eq!(
        text,
        body(
            &crate::diagnostics::DELEGATE_TOKEN_TOO_LARGE,
            "delegated token too large"
        )
    );
}

/// BUSBAR-4058: a governance with no signing material has no delegate signer, so the route answers
/// 503 with the code (mint and revoke share this answer); the mint's claims and random-source
/// failures answer the same code.
#[tokio::test]
async fn err_busbar_4058_no_delegate_signer_answers_503_with_the_code() {
    let gov = governance(false).await;
    assert!(
        gov.signing_material().is_none(),
        "no auth.signing_key: no delegate keyset to sign with"
    );
    assert_eq!(
        crate::diagnostics::DELEGATE_SIGNER_UNAVAILABLE
            .banner()
            .to_string(),
        "BUSBAR-4058"
    );
    let (status, text) = rendered(mint_refused_signer()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        text,
        body(
            &crate::diagnostics::DELEGATE_SIGNER_UNAVAILABLE,
            "delegate signer unavailable"
        )
    );
    for refusal in [MintRefusal::ClaimsRefused, MintRefusal::RandomUnavailable] {
        let (status, text) = rendered(mint_refused(refusal)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refusal:?}");
        assert_eq!(
            text,
            body(
                &crate::diagnostics::DELEGATE_SIGNER_UNAVAILABLE,
                refusal.reason()
            ),
            "{refusal:?}"
        );
    }
}
