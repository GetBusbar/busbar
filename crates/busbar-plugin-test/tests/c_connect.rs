// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-CONNECT (ABI-MIN3-INTERFACE §14): FROM_CORE results arrive in the §8.6 order, before any other call (K10
//! lands the results; plane serving delivers them).
//!
//! W1-K10: a caller connection is begun through core's connection store (the plane-facing form of a missing
//! connection is RF_CONNECT_URL on a refusal; there is no CONNECT intent). BEGIN answers the authorization URL
//! carrying the plugin's own PKCE challenge, after the browser's callback the status is `Ready`, and no plane
//! piece ever carries the grant.

use std::sync::Arc;

use busbar_kernel::connections::ConnStatus;

use crate::k10_rig::{
    if_order, order, plane, resolve, runtime, Deployment, CALLBACK, CONNECTED, GRANT, SUBJECT,
};

#[test]
fn connect_results_arrive_first_in_order() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let connections = Arc::new(deployment.connections());
    let host = deployment.intents(Arc::clone(&connections));
    let who = plane();

    assert_eq!(
        rt.block_on(connections.status(&who, SUBJECT, CONNECTED)),
        ConnStatus::None
    );
    let url = rt
        .block_on(connections.begin(&who, SUBJECT, CONNECTED, Some("/settings/connections")))
        .expect("BEGIN answers the authorization URL");
    let seen = deployment.seen();
    let challenge = seen.challenge.expect("the plugin minted its challenge");
    assert!(
        url.contains(&format!("code_challenge={challenge}")),
        "{url}"
    );

    let state = seen.state_key.expect("BEGIN carried core's state key");
    let back = rt.block_on(connections.callback(
        CALLBACK,
        &format!("code=c0de&iss=https://as.example&state={state}"),
    ));
    assert_eq!(
        back,
        busbar_kernel::connections::CallbackAnswer::Connected {
            location: "/settings/connections".into()
        }
    );
    assert_eq!(
        rt.block_on(connections.status(&who, SUBJECT, CONNECTED)),
        ConnStatus::Ready
    );

    let pieces = resolve(&rt, &host);
    assert_eq!(order(&pieces), if_order());
    for p in &pieces {
        assert!(
            !p.bytes.windows(GRANT.len()).any(|w| w == GRANT),
            "no plane piece carries the grant"
        );
    }
}
