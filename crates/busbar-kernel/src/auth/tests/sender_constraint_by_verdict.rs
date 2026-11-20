// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! KA-F3/F5 (E02): a presented credential is read and judged the same way whichever auth plugins
//! a deployment links. Core reads a candidate only from the carriers it is configured with, and
//! whether a sender-constrained credential is admitted is the verifying instance's verdict, never
//! a branch on which plugin is present.

use axum::http::{HeaderMap, HeaderName, HeaderValue};

use super::candidate_from_metadata;
use crate::auth::verdict_facts::{judge, FactsRefused, VerdictFacts};

fn head(authorization: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(authorization).unwrap(),
    );
    headers
}

fn read(linked: bool, headers: &HeaderMap) -> Option<String> {
    let carriers = [HeaderName::from_static("authorization")];
    candidate_from_metadata(linked, &carriers, headers)
        .map(|candidate| candidate.expose(&crate::seal::lend()).clone())
}

/// The candidate does not depend on whether an authorization server is linked: a bearer is read
/// from its carrier either way, and a presentation in a scheme no configured carrier reads is read
/// by neither.
#[test]
fn the_candidate_is_the_same_with_or_without_an_authorization_server() {
    for authorization in ["Bearer tok", "DPoP tok", "Basic tok", "tok"] {
        let headers = head(authorization);
        assert_eq!(
            read(true, &headers),
            read(false, &headers),
            "{authorization}"
        );
    }
    assert_eq!(read(true, &head("Bearer tok")).as_deref(), Some("tok"));
    assert_eq!(read(true, &head("DPoP tok")), None);
}

/// A sender-constrained credential is admitted or refused by the verifying instance's verdict
/// alone: the same facts give the same answer, and core never reads the credential to decide.
#[test]
fn a_sender_constrained_credential_is_judged_by_the_verdict_alone() {
    const NOW: u64 = 1_800_000_000;
    let proven = VerdictFacts {
        audience: Some("https://gw.example/m"),
        bound: true,
        live_until_s: Some(NOW + 60),
    };
    assert_eq!(judge(&proven, Some("https://gw.example/m"), NOW), Ok(()));
    assert_eq!(
        judge(&proven, Some("https://gw.example/other"), NOW),
        Err(FactsRefused::Audience)
    );
    assert_eq!(
        judge(&proven, Some("https://gw.example/m"), NOW + 60),
        Err(FactsRefused::Lapsed)
    );
}
