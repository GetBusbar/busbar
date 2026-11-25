// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// The gate strips every carrier it read from the head the plane is served (kept from the deleted
/// `the_opaque_caller_uses_only_the_verified_credential_for_every_carrier`, whose relayed-copy half went with the
/// copy: BYOK-MODEL never relays a credential the gate consumed).
#[test]
fn the_gate_strips_every_carrier_it_consumed() {
    {
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer unverified-wire-value"),
        );
        headers.insert(
            "x-custom",
            HeaderValue::from_static("unverified-wire-value"),
        );
        headers.insert("x-safe", HeaderValue::from_static("kept"));
        let consumed = ConsumedCredentials::carrying(&[
            HeaderName::from_static("authorization"),
            HeaderName::from_static("x-custom"),
        ]);
        consumed.strip(&mut headers);
        assert!(!headers.contains_key("authorization"));
        assert!(!headers.contains_key("x-custom"));
        assert_eq!(headers.get("x-safe").unwrap(), "kept");
    }
}

#[tokio::test]
async fn inbound_candidate_metadata_preserves_bearer_and_reads_only_configured_carriers() {
    let carriers = [HeaderName::from_static("authorization")];
    for (scheme, expected) in [("Bearer", Some("candidate")), ("DPoP", None)] {
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("{scheme} candidate")).unwrap(),
        );
        headers.insert("x-safe", HeaderValue::from_static("unchanged"));
        let candidate = candidate_from_metadata(&carriers, &headers);
        assert_eq!(
            candidate
                .as_ref()
                .map(|value| value.expose(&crate::seal::lend()).as_str()),
            expected
        );
        assert_eq!(
            headers.get("authorization").unwrap().to_str().unwrap(),
            format!("{scheme} candidate")
        );
        assert_eq!(headers.get("x-safe").unwrap(), "unchanged");
    }
    let store = crate::real_store::core().await;
    let gov = crate::governance::GovState::new_with_core(
        store,
        None,
        Some(crate::governance::signing::TokenSigner::from_secret_bytes(
            &[7; 32],
            crate::governance::signing::DEFAULT_KID,
        )),
    )
    .await
    .unwrap();
    let now = crate::store::now();
    let (key, token) = gov
        .mint_signed_async(crate::governance::NewKeySpec::default(), now + 3600, now)
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {}", token.expose(&crate::seal::lend()))).unwrap(),
    );
    let candidate = candidate_from_metadata(&carriers, &headers).unwrap();
    let verdict = keys_arm_verdict(
        Some(&gov),
        Some(candidate.expose(&crate::seal::lend())),
        now,
        None,
    );
    assert!(
        matches!(verdict, ChainVerdict::Identified { resolved: Some(resolved), .. } if resolved.id == key.id),
        "candidate preflight checks the real key"
    );
    // The same key in a scheme no configured carrier reads is no candidate at all.
    let mut scheme = HeaderMap::new();
    scheme.insert(
        "authorization",
        HeaderValue::from_str(&format!("DPoP {}", token.expose(&crate::seal::lend()))).unwrap(),
    );
    assert!(candidate_from_metadata(&carriers, &scheme).is_none());
}
