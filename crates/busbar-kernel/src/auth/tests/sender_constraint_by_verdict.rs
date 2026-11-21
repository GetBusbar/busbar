// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! KA-F3/F5 (E02): a presented credential is read and judged the same way whichever auth services
//! a deployment links. Core reads a candidate only from the carriers it is configured with, and
//! whether a sender-constrained credential is admitted is the verifying instance's verdict, never
//! a branch on which service is present. A core-issued credential is judged by core's own `keys`
//! verifier and is never prejudged by the instance-verdict rule.

use std::sync::Arc;

use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderValue};

use super::{candidate_of, AuthMiddleware};
use crate::auth::native_keys::{admit, Presented};
use crate::auth::verdict_facts::{judge, FactsRefused, VerdictFacts};
use crate::governance::signing::TokenSigner;
use crate::governance::{GovState, NewKeySpec};

const ROUTE: &str = "https://gw.example/m";

/// A deployment whose data chain reads `authorization`; `linked`: whether an authorization server
/// is linked.
fn deployment(linked: bool) -> Arc<crate::state::App> {
    let mut app = crate::inbound::native::tests::app();
    let fresh = Arc::get_mut(&mut app).expect("a fresh app");
    fresh.auth = Arc::new(AuthMiddleware {
        keys_in_chain: false,
        native: false,
        chain: Vec::new(),
        readers: Vec::new(),
        reader_by_carrier: Default::default(),
        carriers: vec![AUTHORIZATION],
        issued: crate::issued::IssuedShapes::default(),
    });
    if linked {
        fresh.issuer = Some(Arc::new(()));
    } else {
        fresh.issuer = None;
    }
    app
}

fn head(authorization: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(authorization).unwrap(),
    );
    headers
}

fn read(app: &crate::state::App, headers: &HeaderMap) -> Option<String> {
    candidate_of(app, headers).map(|candidate| candidate.expose(&crate::seal::lend()).clone())
}

/// The candidate does not depend on whether an authorization server is linked: a bearer is read
/// from its carrier either way, and a presentation in a scheme no configured carrier reads is read
/// by neither.
#[test]
fn the_candidate_is_the_same_with_or_without_an_authorization_server() {
    let (linked, unlinked) = (deployment(true), deployment(false));
    for authorization in ["Bearer tok", "DPoP tok", "Basic tok", "tok"] {
        let headers = head(authorization);
        assert_eq!(
            read(&linked, &headers),
            read(&unlinked, &headers),
            "{authorization}"
        );
    }
    assert_eq!(read(&linked, &head("Bearer tok")).as_deref(), Some("tok"));
    assert_eq!(read(&linked, &head("DPoP tok")), None);
}

/// A sender-constrained credential is admitted or refused by the verifying instance's verdict
/// alone: the same facts give the same answer, and core never reads the credential to decide.
#[test]
fn a_sender_constrained_credential_is_judged_by_the_verdict_alone() {
    const NOW: u64 = 1_800_000_000;
    let proven = VerdictFacts {
        audience: Some(ROUTE),
        bound: true,
        live_until_s: Some(NOW + 60),
    };
    assert_eq!(judge(&proven, Some(ROUTE), NOW), Ok(()));
    assert_eq!(
        judge(&proven, Some("https://gw.example/other"), NOW),
        Err(FactsRefused::Audience)
    );
    assert_eq!(
        judge(&proven, Some(ROUTE), NOW + 60),
        Err(FactsRefused::Lapsed)
    );
}

/// E02-C1 (design review m4): "no stated audience = refused" is the rule for an instance's
/// verdict. A core-issued credential carries no instance verdict at all: core's own `keys`
/// verifier judges it, with its signature and its audience claim, so on an audience-bound route it
/// is admitted when minted for that audience and refused otherwise, never prejudged as unbound.
#[tokio::test]
async fn core_issued_credential_not_prejudged() {
    const MINTED: u64 = 1_000;
    const EXPIRES: u64 = 2_000;
    const NOW: u64 = 1_500;
    let gov = GovState::new_with_core(
        crate::real_store::core().await,
        None,
        Some(TokenSigner::from_secret_bytes(&[7; 32], "k1")),
    )
    .await
    .expect("governance over the test store");
    let spec = NewKeySpec {
        name: "e02-c1-core-issued".to_owned(),
        ..NewKeySpec::default()
    };
    let (key, token) = gov
        .mint_signed_for_audience_async(spec, EXPIRES, MINTED, ROUTE)
        .await
        .expect("mint for the route's audience");
    let presented = format!("Bearer {}", token.expose(&crate::seal::lend()));
    let fields = [("authorization", presented.as_bytes())];
    let scanned = Presented::scan(fields.iter().copied(), |_| false);
    // The instance-verdict rule would refuse a verdict that states no audience...
    assert_eq!(
        judge(&VerdictFacts::default(), Some(ROUTE), NOW),
        Err(FactsRefused::Audience)
    );
    // ...but a core-issued credential is core's to judge, and it is admitted for its audience.
    let core = admit(Some(&gov), &scanned, true, Some(ROUTE), NOW)
        .expect("core's own verifier admits a token minted for this route")
        .expect("the head presents a core-issued token");
    assert_eq!(core.subject(), key.id);
    // And refused for another: the judgement is real, not skipped.
    assert!(admit(
        Some(&gov),
        &scanned,
        true,
        Some("https://gw.example/other"),
        NOW
    )
    .is_err());
}
