// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CC-53 (root slice, ARCH-PLAN E15): a line session works with no auth on every plane. The
//! audience a session is bound to is needed only for a credential it presents; a session that
//! presents none is judged by the configured chain alone (open: it runs anonymously; closed: it is
//! refused as an unauthenticated request is), whether or not its plane states a resource. A
//! presented credential with no stated resource is still refused: it cannot be shown to have been
//! issued for this deployment.

use super::session_audience;

#[test]
fn a_session_presenting_no_credential_needs_no_audience() {
    assert_eq!(session_audience(None, false), Some(""));
}

#[test]
fn a_presented_credential_is_bound_to_the_stated_resource() {
    assert_eq!(
        session_audience(Some("https://gw.example/x"), true),
        Some("https://gw.example/x")
    );
    assert_eq!(
        session_audience(Some("https://gw.example/x"), false),
        Some("https://gw.example/x")
    );
}

#[test]
fn a_presented_credential_with_no_stated_resource_is_refused() {
    assert_eq!(session_audience(None, true), None);
}
