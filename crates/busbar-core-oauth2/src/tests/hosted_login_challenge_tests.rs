// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// RFC 9110 section 15.5.2: a 401 carries `WWW-Authenticate`. The declined sign-in page, from the
/// callback and from the credential form, keeps its HTML and carries core's generic challenge.
#[test]
fn a_declined_sign_in_page_is_a_401_with_a_challenge() {
    let called = callback_outcome("idp", LoginOutcome::Reject).unwrap_err();
    let submitted = credential_outcome("test-login-double", LoginOutcome::Reject).unwrap_err();
    for (path, resp) in [("callback", called), ("credential form", submitted)] {
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(
            resp.headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some(busbar_kernel::auth::core_answer::GENERIC_CHALLENGE),
            "{path}: a 401 without WWW-Authenticate",
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.starts_with("text/html")),
            Some(true),
            "{path}: the declined page keeps its HTML",
        );
    }
}
