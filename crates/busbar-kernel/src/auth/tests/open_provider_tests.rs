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

/// Designer 2A-sec-B K2 (doctor-authorised answer change for the admin door): a STOPPED auth provider does not
/// recover by itself, so the admin door's no-verdict 503 states no `Retry-After` for it (a client would retry every
/// second at something only a new lease clears). An open provider still states its remaining cooldown, and a
/// no-verdict with no provider stopped or open (a module failure, a deadline) still states the fixed second.
#[test]
fn a_stopped_auth_provider_states_no_wait_at_the_admin_door() {
    assert_eq!(
        admin_no_verdict_wait(None, true),
        None,
        "a stopped provider: 503 with no Retry-After"
    );
    assert_eq!(
        admin_no_verdict_wait(Some(7), true),
        Some(7),
        "an open provider states its cooldown even beside a stopped one"
    );
    assert_eq!(
        admin_no_verdict_wait(None, false),
        Some(1),
        "a no-verdict with nothing open or stopped: the fixed second"
    );
    assert_eq!(
        admin_no_verdict_wait(Some(0), false),
        Some(1),
        "a cooldown that just passed: retry in a second"
    );
}
