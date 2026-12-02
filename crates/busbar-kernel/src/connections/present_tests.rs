// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CONNECT-EMIT: a caller-mode member presents the verified caller's own grant through the upstream's auth
//! instance (O_CALLER_GRANT), stores its GRANT_UPDATE before the credential is used, and with no grant held
//! answers connect-required with the address minted for that caller ([`SeatGrants`]).

use super::*;
use crate::auth::native_chain::ANONYMOUS;
use crate::plane_driver::port_intents::Namespace;

/// The plane instance `plane()` names: `tools` of `plane-a`.
fn seat(rig: &Rig) -> SeatGrants<StoreRecords> {
    SeatGrants::new(
        Arc::new(rig.replica()),
        Namespace {
            plugin: Arc::from("plane-a"),
            name: Arc::from("tools"),
            instance: 3,
            slot: 0,
        },
    )
}

fn cx() -> CallCx {
    CallCx {
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
        request_id: 0,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

async fn present(grants: &SeatGrants<StoreRecords>, subject: Option<&str>) -> CallerPresented {
    let request = UpstreamIn {
        method: "POST",
        url: "https://upstream-x.example/api",
        headers: busbar_ports::auth::Head::default(),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
    };
    grants.present(cx(), subject, "upstream-x", &request).await
}

fn authorization(presented: &CallerPresented) -> Option<String> {
    let CallerPresented::Credential(answer) = presented else {
        return None;
    };
    answer
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| String::from_utf8_lossy(value.as_slice()).into_owned())
}

#[tokio::test]
async fn a_caller_with_no_connection_is_answered_with_the_address_minted_for_them() {
    let rig = Rig::new().await;
    let grants = seat(&rig);
    let CallerPresented::ConnectRequired(Some(url)) = present(&grants, Some("alice")).await else {
        panic!("no grant held: connect-required with core's address");
    };
    assert!(url.starts_with(PUBLIC), "{url}");
    assert!(
        rig.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .outbound_grant
            .is_none(),
        "the auth instance is never asked without a grant"
    );
    // The address begins the login for alice, and for nobody else.
    let conns = rig.replica();
    let query = url.split_once('?').map_or("", |(_, q)| q);
    assert!(matches!(
        conns.visit(query, "alice").await,
        VisitAnswer::Redirect { .. }
    ));
}

#[tokio::test]
async fn the_anonymous_subject_and_no_principal_get_no_address_and_no_grant() {
    let rig = Rig::new().await;
    let grants = seat(&rig);
    connected(&rig, &rig.replica(), ANONYMOUS).await;
    for subject in [None, Some(ANONYMOUS), Some("")] {
        assert!(
            matches!(
                present(&grants, subject).await,
                CallerPresented::ConnectRequired(None)
            ),
            "{subject:?}"
        );
    }
    assert!(
        rig.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .outbound_grant
            .is_none(),
        "no grant is ever presented for a subject that is not verified"
    );
}

#[tokio::test]
async fn the_callers_own_grant_is_presented_and_its_update_is_stored_first() {
    let rig = Rig::new().await;
    let grants = seat(&rig);
    let conns = rig.replica();
    connected(&rig, &conns, "alice").await;

    let presented = present(&grants, Some("alice")).await;
    assert_eq!(
        authorization(&presented).as_deref(),
        Some("Bearer access-1")
    );
    let CallerPresented::Credential(answer) = &presented else {
        unreachable!();
    };
    assert!(
        answer.grant_update.is_none(),
        "the update never travels with the credential"
    );
    assert_eq!(
        rig.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .outbound_grant
            .as_deref(),
        Some(b"refresh-token-1".as_slice()),
        "the stored grant is passed as O_CALLER_GRANT"
    );
    assert_eq!(
        conns
            .grant(&plane(), "alice", "upstream-x")
            .await
            .as_deref(),
        Some(b"refresh-token-2".as_slice()),
        "the GRANT_UPDATE replaced the stored grant"
    );
    assert_eq!(
        authorization(&present(&grants, Some("alice")).await).as_deref(),
        Some("Bearer access-2"),
        "the next attempt presents the updated grant"
    );
    // Another subject holds no connection of alice's.
    assert!(matches!(
        present(&grants, Some("mallory")).await,
        CallerPresented::ConnectRequired(Some(_))
    ));
}

#[tokio::test]
async fn a_grant_the_server_revoked_is_deleted_and_the_caller_is_asked_to_connect_again() {
    let rig = Rig::new().await;
    let grants = seat(&rig);
    let conns = rig.replica();
    connected(&rig, &conns, "alice").await;
    conns
        .update(&plane(), "alice", "upstream-x", b"revoked")
        .await
        .expect("a grant the server will refuse");

    assert!(matches!(
        present(&grants, Some("alice")).await,
        CallerPresented::ConnectRequired(Some(_))
    ));
    assert_eq!(
        conns.status(&plane(), "alice", "upstream-x").await,
        crate::connections::ConnStatus::None,
        "the revoked grant is deleted"
    );
}

#[tokio::test]
async fn an_upstream_without_a_caller_connection_is_never_presented() {
    let rig = Rig::new().await;
    let grants = seat(&rig);
    let request = UpstreamIn {
        method: "POST",
        url: "https://plain.example/api",
        headers: busbar_ports::auth::Head::default(),
        body_sha256: None,
        caller_cred: &[],
        scope: None,
        caller_grant: None,
        min_valid_s: 0,
        framed: false,
    };
    for upstream in ["plain", "open", "unknown"] {
        assert!(
            matches!(
                grants
                    .present(cx(), Some("alice"), upstream, &request)
                    .await,
                CallerPresented::Failed
            ),
            "{upstream}"
        );
    }
}

#[tokio::test]
async fn held_grant_revoke_is_scoped_and_cannot_miss_a_revoke_before_poll() {
    let rig = Rig::new().await;
    let connections = Arc::new(rig.replica());
    let grants = SeatGrants::new(
        connections.clone(),
        Namespace {
            plugin: "plane-a".into(),
            name: "tools".into(),
            instance: 3,
            slot: 0,
        },
    );
    let mut alice = grants.revoked("alice", "upstream-x");
    connections
        .revoke(&plane(), "bob", "upstream-x")
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(1), &mut alice)
            .await
            .is_err(),
        "another subject cannot cancel Alice's stream"
    );
    connections
        .revoke(&plane(), "alice", "upstream-x")
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), alice)
        .await
        .unwrap();

    let before_poll = grants.revoked("alice", "upstream-x");
    connections
        .update(&plane(), "alice", "upstream-x", b"")
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), before_poll)
        .await
        .unwrap();
    assert!(
        connections
            .grant(&plane(), "alice", "upstream-x")
            .await
            .is_none(),
        "an empty update removes custody and ends existing holds"
    );
}

#[tokio::test]
async fn a_held_grant_receiver_that_lags_revocations_fails_closed() {
    let rig = Rig::new().await;
    let connections = Arc::new(rig.replica());
    let grants = SeatGrants::new(
        connections.clone(),
        Namespace {
            plugin: "plane-a".into(),
            name: "tools".into(),
            instance: 3,
            slot: 0,
        },
    );
    let alice = grants.revoked("alice", "upstream-x");
    for _ in 0..65 {
        connections
            .revoke(&plane(), "bob", "upstream-x")
            .await
            .unwrap();
    }
    tokio::time::timeout(std::time::Duration::from_secs(1), alice)
        .await
        .unwrap();
}
