// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PD-ERR1B: `DELETE /auth/delegate/{id}` answers each revoke refusal with its documented status
//! and stable `BUSBAR-NNNN` code, rendered by the route's own answer ([`super::revoke_refused`]).

use super::*;
use busbar_contract::records::RecordStoreError;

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

/// BUSBAR-4059: a revoke whose store write fails answers 503 with the code in the body.
#[tokio::test]
async fn err_busbar_4059_a_revoke_store_failure_answers_503_with_the_code() {
    let refusal = RevokeRefusal::Store(RecordStoreError::from(
        "the identity store refused".to_string(),
    ));
    let (status, text) = rendered(revoke_refused(refusal)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        crate::diagnostics::DELEGATE_REVOKE_STORE_UNAVAILABLE
            .banner()
            .to_string(),
        "BUSBAR-4059"
    );
    assert_eq!(
        text,
        r#"{"code":"BUSBAR-4059","error":"delegate revoke store unavailable"}"#
    );
}

/// Control: the other refusals do not answer under 4059 (a rate limit is 429 under its own code;
/// an unknown id is a bare 404).
#[tokio::test]
async fn err_busbar_4059_other_revoke_refusals_do_not_use_the_store_code() {
    let (status, text) = rendered(revoke_refused(RevokeRefusal::RateLimited)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(!text.contains("BUSBAR-4059"), "{text}");
    let (status, text) = rendered(revoke_refused(RevokeRefusal::NotFound)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!text.contains("BUSBAR-4059"), "{text}");
}
