// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-MCP-CHALLENGE (H-MCP-AUTHZ; IF §12.12 rules C1-C6, Owner-Ruling: ABI-CHANGE-IS-ROUTINE (additive tags)). Core
//! agnostic: over the kernel's connection store and the K10 rig's fake connection plugin, so PT2b
//! (busbar-core-tail) must carry every case. A caller-mode binding whose style states STYLE_CHALLENGE dials first
//! (C1), connects after the member's challenge with it handed to BEGIN (C5), keeps its grant on a 403 step-up and
//! refreshes once on a 401 before dropping it (C2), is capped at three challenged re-authorizations per demanded
//! scope set across every store owner, never reset by a grant (C3); a plain connect row stays v1 (C5, N9); a binding
//! without STYLE_CHALLENGE ignores the challenge (C6).

use std::sync::Arc;

use busbar_kernel::connections::{
    CallbackAnswer, CallerPresented, Challenged, ConnStatus, SeatGrants, StoreConnections,
    VisitAnswer, CHALLENGED_AUTHORIZATIONS_MAX,
};
use busbar_kernel::plugin_records::{PluginRecords, Scope, StoreRecords};
use busbar_plugin_sdk::host_side::caller::{CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::auth::{Head, UpstreamIn};
use busbar_ports::CallCx;

use crate::k10_rig::{
    plane, runtime, Deployment, CHALLENGED, CHALLENGED_CALLBACK, CONNECTED, GRANT, REFRESHED,
    SUBJECT,
};

/// The member's first-contact challenge (a 401 with the scope it demands), as a plane states it.
const FIRST: &str = "Bearer resource_metadata=\"https://challenged.example/.well-known/oauth-protected-resource\", scope=\"mcp:basic\"";
/// A 403 step-up demanding one scope set (its tokens in another order, the same set).
const STEP_UP: &str = "Bearer error=\"insufficient_scope\", scope=\"mcp:write mcp:basic\"";
const STEP_UP_SAME_SET: &str =
    "Bearer error=\"insufficient_scope\", scope=\"mcp:basic  mcp:write mcp:basic\"";
/// A step-up demanding another scope set.
const STEP_UP_OTHER: &str = "Bearer error=\"insufficient_scope\", scope=\"mcp:admin\"";
/// A 401 on a presented grant.
const INVALID: &str = "Bearer error=\"invalid_token\"";

type Conns = StoreConnections<Arc<StoreRecords>>;

fn cx() -> CallCx {
    CallCx {
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
        request_id: 0,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

fn challenged(
    rt: &tokio::runtime::Runtime,
    conns: &Conns,
    upstream: &str,
    challenge: &str,
    presented: bool,
) -> Challenged {
    let who = plane();
    rt.block_on(conns.challenged(cx(), &who, SUBJECT, upstream, challenge, presented))
}

/// The query of a minted connect URL.
fn query(url: &str) -> &str {
    url.split_once('?').expect("a connect URL carries its id").1
}

/// The minted URL of a [`Challenged::Connect`].
fn minted(settled: Challenged) -> Box<str> {
    match settled {
        Challenged::Connect(Some(url)) => url,
        other => panic!("the caller is sent to connect with a URL, got {other:?}"),
    }
}

/// Visits `url` as the subject on `visitor` and completes the login on the challenged upstream's callback.
fn visit_and_connect(
    rt: &tokio::runtime::Runtime,
    deployment: &Deployment,
    visitor: &Conns,
    url: &str,
) {
    let answer = rt.block_on(visitor.visit(query(url), SUBJECT));
    assert!(matches!(answer, VisitAnswer::Redirect { .. }), "{answer:?}");
    let state = deployment.seen().state_key.expect("BEGIN ran");
    assert_eq!(
        rt.block_on(visitor.callback(
            CHALLENGED_CALLBACK,
            &format!("code=c0de&iss=https://as.example&state={state}")
        )),
        CallbackAnswer::Connected {
            location: "/".into()
        }
    );
}

fn grant(rt: &tokio::runtime::Runtime, conns: &Conns, upstream: &str) -> Option<Vec<u8>> {
    rt.block_on(conns.grant(&plane(), SUBJECT, upstream))
        .map(|g| g.as_slice().to_vec())
}

/// The connect-URL rows core holds, and of them those under the v2 key prefix (C5).
fn url_rows(rt: &tokio::runtime::Runtime, deployment: &Deployment) -> (u32, u32) {
    let records = StoreRecords::new(Arc::clone(&deployment.store));
    let ns = Caller {
        plugin: "\0busbar",
        kind: KindCode::Plane,
        name: "connect-url",
        instance: 0,
        slot: 0,
        chain: 0,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits::default(),
    };
    let all = rt
        .block_on(records.list(&ns, Scope::default(), b"", 64, &mut |_, _| {}))
        .expect("the rows list");
    let v2 = rt
        .block_on(records.list(&ns, Scope::default(), b"v2/", 64, &mut |_, _| {}))
        .expect("the v2 rows list");
    (all, v2)
}

/// C1: with no grant a STYLE_CHALLENGE binding is presented uncredentialed (a binding without it is sent to
/// connect before any dial, as before); the member's challenge then mints a v2 connect URL whose visit hands BEGIN
/// the challenge verbatim and no prior grant.
#[test]
fn c1_first_contact_dials_uncredentialed_and_its_challenge_sends_the_caller_to_connect() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let conns = Arc::new(deployment.connections());
    let grants = SeatGrants::new(Arc::clone(&conns), Deployment::namespace());
    let request = UpstreamIn {
        method: "POST",
        url: "https://challenged.example/mcp",
        headers: Head::default(),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
    };
    let presented = rt.block_on(grants.present(cx(), Some(SUBJECT), CHALLENGED, &request));
    assert!(
        matches!(presented, CallerPresented::Uncredentialed),
        "first contact is uncredentialed"
    );
    assert!(
        deployment.seen().outbound.is_empty(),
        "outbound is not called"
    );
    let plain = rt.block_on(grants.present(cx(), Some(SUBJECT), CONNECTED, &request));
    assert!(
        matches!(plain, CallerPresented::ConnectRequired(Some(_))),
        "without STYLE_CHALLENGE the caller connects before any dial"
    );

    let url = minted(challenged(&rt, &conns, CHALLENGED, FIRST, false));
    let replica = deployment.connections();
    visit_and_connect(&rt, &deployment, &replica, &url);
    let seen = deployment.seen();
    assert_eq!(seen.login_challenge.as_deref(), Some(FIRST));
    assert_eq!(seen.prior_grant, None, "no grant was held");
    assert_eq!(grant(&rt, &conns, CHALLENGED).as_deref(), Some(GRANT));
}

/// C2 (403 `insufficient_scope`): the grant is kept, the caller is sent to connect with the challenge, and the
/// visit's BEGIN is handed the stored grant (L_PRIOR_GRANT) beside it.
#[test]
fn c2_a_step_up_keeps_the_grant_and_hands_it_to_begin() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let conns = deployment.connections();
    visit_and_connect(
        &rt,
        &deployment,
        &conns,
        &minted(challenged(&rt, &conns, CHALLENGED, FIRST, false)),
    );
    let url = minted(challenged(&rt, &conns, CHALLENGED, STEP_UP, true));
    assert_eq!(
        grant(&rt, &conns, CHALLENGED).as_deref(),
        Some(GRANT),
        "a 403 step-up keeps the grant"
    );
    assert!(
        deployment.seen().outbound.is_empty(),
        "a step-up refreshes nothing"
    );
    let answer = rt.block_on(conns.visit(query(&url), SUBJECT));
    assert!(matches!(answer, VisitAnswer::Redirect { .. }), "{answer:?}");
    let seen = deployment.seen();
    assert_eq!(seen.login_challenge.as_deref(), Some(STEP_UP));
    assert_eq!(seen.prior_grant.as_deref(), Some(GRANT));
}

/// C2 (401): the grant is re-presented once with a forced refresh (F_MIN_VALID_S = u32::MAX) and the refreshed
/// grant is kept; a 401 again while that refresh stands deletes the grant and sends the caller to connect. A dead
/// refresh (R_CONNECT_REQUIRED) deletes the grant at once.
#[test]
fn c2_a_401_refreshes_once_and_a_401_after_the_refresh_deletes_the_grant() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let conns = deployment.connections();
    visit_and_connect(
        &rt,
        &deployment,
        &conns,
        &minted(challenged(&rt, &conns, CHALLENGED, FIRST, false)),
    );
    assert_eq!(
        challenged(&rt, &conns, CHALLENGED, INVALID, true),
        Challenged::Refreshed
    );
    let seen = deployment.seen();
    assert_eq!(seen.outbound.len(), 1, "one forced refresh");
    assert_eq!(seen.outbound[0], (u32::MAX, Some(GRANT.to_vec())));
    assert_eq!(grant(&rt, &conns, CHALLENGED).as_deref(), Some(REFRESHED));

    // The refreshed attempt is challenged again: the grant is dropped, the caller connects with the challenge.
    let replica = deployment.connections();
    let url = minted(challenged(&rt, &replica, CHALLENGED, INVALID, true));
    assert_eq!(deployment.seen().outbound.len(), 1, "no second refresh");
    assert_eq!(
        rt.block_on(conns.status(&plane(), SUBJECT, CHALLENGED)),
        ConnStatus::None
    );
    visit_and_connect(&rt, &deployment, &conns, &url);
    assert_eq!(deployment.seen().login_challenge.as_deref(), Some(INVALID));

    // A new grant gets its own one refresh; a dead one deletes the grant at once.
    deployment.refresh_dead(true);
    let url = minted(challenged(&rt, &conns, CHALLENGED, INVALID, true));
    assert!(!url.is_empty());
    assert_eq!(
        rt.block_on(conns.status(&plane(), SUBJECT, CHALLENGED)),
        ConnStatus::None
    );
}

/// C3: three challenged re-authorizations per demanded scope set, counted across two store owners, never reset by
/// the grants they store; at the cap the exchange is denied and a visit is the failed page. Another scope set counts
/// apart; REVOKE clears the count.
#[test]
fn c3_the_cap_is_three_across_store_owners_per_scope_set_and_a_grant_never_resets_it() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let a = deployment.connections();
    let b = deployment.connections();
    assert_eq!(CHALLENGED_AUTHORIZATIONS_MAX, 3);
    for round in 0..CHALLENGED_AUTHORIZATIONS_MAX {
        let (minter, visitor) = if round % 2 == 0 { (&a, &b) } else { (&b, &a) };
        let challenge = if round == 1 {
            STEP_UP_SAME_SET
        } else {
            STEP_UP
        };
        let url = minted(challenged(&rt, minter, CHALLENGED, challenge, round > 0));
        visit_and_connect(&rt, &deployment, visitor, &url);
        assert_eq!(grant(&rt, &a, CHALLENGED).as_deref(), Some(GRANT));
    }
    assert_eq!(
        challenged(&rt, &a, CHALLENGED, STEP_UP, true),
        Challenged::Denied
    );
    assert_eq!(
        challenged(&rt, &b, CHALLENGED, STEP_UP_SAME_SET, true),
        Challenged::Denied,
        "the same scope set, in any order, shares the cap"
    );
    let late = rt
        .block_on(a.connect_url_challenged(&plane(), SUBJECT, CHALLENGED, STEP_UP))
        .expect("a URL minted before the cap was reached");
    assert_eq!(
        rt.block_on(b.visit(query(&late), SUBJECT)),
        VisitAnswer::Failed,
        "a fourth visit begins nothing"
    );
    assert_eq!(
        grant(&rt, &a, CHALLENGED).as_deref(),
        Some(GRANT),
        "the cap keeps the grant"
    );

    // Another demanded scope set is not locked out.
    let other = minted(challenged(&rt, &b, CHALLENGED, STEP_UP_OTHER, true));
    visit_and_connect(&rt, &deployment, &a, &other);

    // REVOKE clears the count.
    rt.block_on(a.revoke(&plane(), SUBJECT, CHALLENGED))
        .expect("REVOKE");
    minted(challenged(&rt, &b, CHALLENGED, STEP_UP, false));
}

/// C5 / N9: a plain connect-required URL keeps its v1 row; only a URL minted with a challenge is a v2 row. Both
/// are taken once.
#[test]
fn c5_a_plain_connect_row_stays_v1_and_only_a_challenged_row_is_v2() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let conns = deployment.connections();
    let plain = rt
        .block_on(conns.connect_url(&plane(), SUBJECT, CHALLENGED))
        .expect("a plain URL");
    assert_eq!(url_rows(&rt, &deployment), (1, 0), "a plain row is v1");
    let url = minted(challenged(&rt, &conns, CHALLENGED, FIRST, false));
    assert_eq!(url_rows(&rt, &deployment), (2, 1), "a challenged row is v2");

    let answer = rt.block_on(conns.visit(query(&plain), SUBJECT));
    assert!(matches!(answer, VisitAnswer::Redirect { .. }), "{answer:?}");
    assert_eq!(
        deployment.seen().login_challenge,
        None,
        "a v1 row carries no challenge"
    );
    let answer = rt.block_on(conns.visit(query(&url), SUBJECT));
    assert!(matches!(answer, VisitAnswer::Redirect { .. }), "{answer:?}");
    assert_eq!(deployment.seen().login_challenge.as_deref(), Some(FIRST));
    assert_eq!(url_rows(&rt, &deployment), (0, 0), "each row is taken once");
    assert_eq!(
        rt.block_on(conns.visit(query(&url), SUBJECT)),
        VisitAnswer::SecurityCheck
    );
}

/// C6: a caller-mode binding whose style does not state STYLE_CHALLENGE ignores the member's challenge: its grant
/// stays, nothing is refreshed, no URL is minted.
#[test]
fn c6_a_binding_without_the_challenge_style_ignores_the_challenge() {
    let rt = runtime();
    let deployment = rt.block_on(Deployment::new());
    let conns = deployment.connections();
    assert_eq!(
        crate::k10_rig::connect(&rt, &deployment, &conns, "&iss=https://as.example"),
        CallbackAnswer::Connected {
            location: "/".into()
        }
    );
    for (challenge, presented) in [(STEP_UP, true), (INVALID, true), (FIRST, false)] {
        assert_eq!(
            challenged(&rt, &conns, CONNECTED, challenge, presented),
            Challenged::Ignored
        );
    }
    assert_eq!(grant(&rt, &conns, CONNECTED).as_deref(), Some(GRANT));
    assert!(deployment.seen().outbound.is_empty());
    assert_eq!(url_rows(&rt, &deployment), (0, 0));
}
