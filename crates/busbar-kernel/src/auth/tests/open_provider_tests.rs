// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 N7, auth: while an auth provider's breaker is open the chain position answers no
//! verdict. The request is never admitted and never answered 401 (its credential was not judged): it is answered
//! 503 with `Retry-After` = the provider's remaining cooldown (whole seconds, at least 1).

use super::*;

#[test]
fn no_request_is_admitted_while_an_auth_provider_is_open() {
    let refused =
        admin_principal_or_response(AdminDoor::Unavailable(VerifierUnavailable::NoVerdict))
            .expect_err("an open provider admits no one");
    assert_eq!(
        refused.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "fail closed with 503, never 401: the credential was not judged"
    );
    assert!(
        refused
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none(),
        "no challenge: nothing was refused for the credential"
    );
    let after = refused
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    assert!(
        after.is_some_and(|secs| secs >= 1),
        "Retry-After is stated: {after:?}"
    );
}

#[test]
fn an_open_auth_provider_states_its_remaining_cooldown() {
    assert_eq!(
        retry_after_of_cooldown(Some(7)),
        7,
        "the remaining cooldown"
    );
    assert_eq!(
        retry_after_of_cooldown(Some(0)),
        1,
        "a cooldown that just passed: retry in a second"
    );
    assert_eq!(
        retry_after_of_cooldown(None),
        1,
        "none open: the fixed second"
    );
    let refused = admin_unavailable_response_after(7);
    assert_eq!(
        refused.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        refused
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("7")
    );
}
