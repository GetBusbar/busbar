// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait};
use busbar_core_admin::governance::GovernanceError;

/// An admin answer with the envelope's `request_id` blanked. Every envelope carries the id of the
/// request that raised it (docs/admin-api.md, "The error contract"), so two answers to two calls
/// differ in that one member alone; everything else must be equal.
fn blind_to_request_id(mut answer: AdminAnswer) -> AdminAnswer {
    const MEMBER: &str = "\"request_id\":\"";
    let text = String::from_utf8(answer.body).expect("the envelope is text");
    let body = match text.find(MEMBER) {
        Some(at) => {
            let start = at + MEMBER.len();
            let end = start + text[start..].find('"').expect("the request id is closed");
            format!("{}{}", &text[..start], &text[end..])
        }
        None => text,
    };
    answer.body = body.into_bytes();
    answer
}

/// The documented admin error envelope: the top-level diagnostic `code`, then `error.code`,
/// `error.reason`, `error.message`, an engine-minted `request_id`, `retryable` and `details`.
fn assert_envelope(body: &[u8], banner: &str, code: &str, reason: &str, message: &str) {
    let envelope: json::Value = json::parse_value(body).expect("the envelope is JSON");
    assert_eq!(envelope["code"].as_str(), Some(banner), "{envelope}");
    let error = &envelope["error"];
    assert_eq!(error["code"].as_str(), Some(code), "{envelope}");
    assert_eq!(error["reason"].as_str(), Some(reason), "{envelope}");
    assert_eq!(error["message"].as_str(), Some(message), "{envelope}");
    assert!(
        error["request_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("r_")),
        "{envelope}"
    );
    assert_eq!(error["retryable"].as_bool(), Some(false), "{envelope}");
}

#[test]
fn cloned_admin_carrier_keeps_original_empty_request_and_exact_query_presence() {
    use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};

    let process = ProcessAdmission::new(1);
    let lease = process.try_enter(AdmissionClass::Data).unwrap();
    let fields = [
        ("x-original", b"\xff".as_slice()),
        ("x-original", b"second"),
    ];
    let snapshot = ChargedRequestSnapshot::capture(
        SnapshotInput {
            method: "GET",
            path: "/api/v1/admin/audit",
            query: "",
            query_present: true,
            authority: "node.example",
            headers: fields.iter().copied(),
            peer: "192.0.2.1:42",
            tls_peer_cert: b"certificate",
            body: &[],
            now_s: 42,
        },
        &lease,
    )
    .unwrap();
    let request = AdminRequest::from_snapshot(snapshot.clone(), 7);
    let retained = request.clone();
    assert!(Arc::ptr_eq(request.snapshot(), retained.snapshot()));
    assert!(retained.snapshot().request().same_request(&lease));
    assert_eq!(retained.path(), "/api/v1/admin/audit?");
    assert_eq!(retained.headers().collect::<Vec<_>>(), fields);
    assert_eq!(retained.snapshot().peer(), "192.0.2.1:42");
    assert_eq!(retained.snapshot().tls_peer_cert(), b"certificate");
    drop((request, snapshot, lease));
    assert!(process.try_enter(AdmissionClass::Data).is_err());
    drop(retained);
    assert!(process.try_enter(AdmissionClass::Data).is_ok());
}

#[test]
fn admin_http_body_projection_retains_same_snapshot_without_copying() {
    use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};

    let process = ProcessAdmission::new(1);
    let lease = process.try_enter(AdmissionClass::Data).unwrap();
    let snapshot = ChargedRequestSnapshot::capture(
        SnapshotInput {
            method: "POST",
            path: "/api/v1/admin/config/apply",
            query: "",
            query_present: false,
            authority: "node",
            headers: std::iter::empty(),
            peer: "",
            tls_peer_cert: &[],
            body: b"original body",
            now_s: 1,
        },
        &lease,
    )
    .unwrap();
    let request = AdminRequest::from_snapshot(snapshot, 8);
    let projected = request.snapshot().body_bytes();
    assert_eq!(projected.as_ptr(), request.body().as_ptr());
    drop((request, lease));
    assert!(process.try_enter(AdmissionClass::Data).is_err());
    assert_eq!(projected.as_ref(), b"original body");
    drop(projected);
    assert!(process.try_enter(AdmissionClass::Data).is_ok());
}

fn a_fresh_unit() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn a_request() -> AdminRequest {
    AdminRequest::test_fixture(crate::root::units_admin::TestAdminRequest {
        method: "GET".to_string(),
        path: "/api/v1/admin/audit?limit=4".to_string(),
        credential: Some("admin-token".to_string()),
        headers: vec![("accept".to_string(), "application/json".to_string())],
        body: Vec::new(),
        at: 1_700_000_000,
        unit: a_fresh_unit(),
    })
}

#[test]
fn debug_redacts_the_presented_credential_and_the_header_it_arrived_in() {
    const SECRET: &str = "a-distinctive-admin-secret-7f31c9";
    let request = AdminRequest::test_fixture(crate::root::units_admin::TestAdminRequest {
        method: "POST".to_string(),
        path: "/api/v1/admin/config/apply".to_string(),
        credential: Some(SECRET.to_string()),
        headers: vec![
            ("authorization".to_string(), format!("Bearer {SECRET}")),
            ("x-admin-token".to_string(), SECRET.to_string()),
            ("content-type".to_string(), "application/json".to_string()),
        ],
        body: b"{}".to_vec(),
        at: 1_700_000_000,
        unit: a_fresh_unit(),
    });

    let rendered = format!("{request:?}");
    assert!(
        !rendered.contains(SECRET),
        "Debug must never carry the presented credential — not in the field, not in the header it \
         arrived in. Got: {rendered}"
    );
    assert!(rendered.contains("AdminRequest"));
    for value in [
        "/api/v1/admin/config/apply",
        "authorization",
        "Bearer",
        "application/json",
        "{}",
    ] {
        assert!(
            !rendered.contains(value),
            "snapshot content leaked in Debug: {rendered}"
        );
    }
}

/// G04: the retired header is the one the distribution states, never a word the root spells: a head
/// presenting only the stated header is refused as the retired one, one carrying a non-empty Bearer
/// beside it is judged on Authorization, and with no header stated nothing is the retired header (the
/// ordinary door refuses it all the same).
#[test]
fn the_retired_header_is_the_one_the_distribution_states() {
    const STATED: &str = "x-old-operator-carrier";
    assert!(presents_retired_header_only_in(
        Some(STATED),
        [(STATED, &b"secret"[..])]
    ));
    assert!(presents_retired_header_only_in(
        Some(STATED),
        [("X-Old-Operator-Carrier", &b"secret"[..])]
    ));
    assert!(presents_retired_header_only_in(
        Some(STATED),
        [(STATED, &b"secret"[..]), ("authorization", &b"Bearer "[..])]
    ));
    assert!(!presents_retired_header_only_in(
        Some(STATED),
        [
            (STATED, &b"secret"[..]),
            ("authorization", &b"Bearer tok"[..])
        ]
    ));
    assert!(!presents_retired_header_only_in(
        Some(STATED),
        [("x-admin-token", &b"secret"[..])]
    ));
    for head in [
        &[(STATED, &b"secret"[..])][..],
        &[("x-admin-token", &b"secret"[..])][..],
        &[][..],
    ] {
        assert!(!presents_retired_header_only_in(None, head.iter().copied()));
    }
    assert_eq!(
        retired_header_message_for(STATED),
        "the x-old-operator-carrier header is no longer accepted, send the token as \
         `Authorization: Bearer <token>`"
    );
}

#[test]
fn the_door_answers_the_published_releases_own_bytes() {
    const GOLDEN: &str = include_str!(concat!(
        env!("BUSBAR_CORE_DIR"),
        "/../../testing/shadow-oracle/golden/1.5.5/cells/admin.ops__GetConfig__unauth.json"
    ));
    let cell: json::Value = json::parse_value(GOLDEN.as_bytes()).expect("the golden cell parses");
    let answer = door_answer();
    assert!(
        answer.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("www-authenticate") && value == "Bearer"
        }),
        "an unidentified admin caller receives the supported authentication challenge"
    );

    assert_eq!(
        u64::from(answer.status),
        cell["status"].as_u64().expect("the cell records a status"),
        "the door's status is the recorded one"
    );

    // 1.6 answers in the one documented envelope (docs/admin-api.md, "The error contract"): the
    // published release's `error.code` is kept, and the envelope adds the diagnostic `code`,
    // `reason`, `request_id`, `retryable` and `details`. The 1.5.5 bytes are no longer the contract.
    let recorded_code = cell["body"]["json"]["error"]["code"]
        .as_str()
        .expect("the recorded body names its code");
    assert_envelope(
        &answer.body,
        "BUSBAR-8102",
        recorded_code,
        "credential_invalid",
        "missing or invalid admin credential (Bearer)",
    );
}

#[test]
fn a_grant_that_does_not_reach_the_endpoint_is_answered_with_the_scope_it_needed() {
    let answer = scope_answer(&a_request());
    assert_eq!(answer.status, 403);
    assert_envelope(
        &answer.body,
        "BUSBAR-8104",
        "forbidden",
        "insufficient_scope",
        "insufficient scope: this endpoint requires `read-only`",
    );
    // Owner rule 42 (RFC 6750 §3.1): the challenge and the body name the scope that would have
    // sufficed, in the spec's words.
    assert!(
        answer.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("www-authenticate")
                && value == r#"Bearer error="insufficient_scope", scope="read-only""#
        }),
        "the 403 carries the insufficient_scope challenge: {:?}",
        answer.headers
    );
    let envelope: json::Value = json::parse_value(&answer.body).expect("the envelope is JSON");
    assert_eq!(
        envelope["error"]["details"]["required_scope"].as_str(),
        Some("read-only"),
        "{envelope}"
    );
}

#[tokio::test]
async fn a_walk_dropped_before_its_answer_still_releases_the_drain_it_asked_for() {
    busbar_core_admin::restart::drain_released_at_exit();
    let unit = a_fresh_unit();

    busbar_core_admin::restart::UnitDrain::of_unit(unit)
        .scoping(async {
            busbar_core_admin::restart::begin_drain();
        })
        .await;

    let exit = ExitPath { unit };
    drop(exit);

    assert!(
        !busbar_core_admin::restart::UnitDrain::of_unit(unit).release(),
        "the drop released the ask, so there is nothing left for a later exit to release — \
         which is the leak: without the guard this would still be standing"
    );
}

#[tokio::test]
async fn a_body_the_wrap_will_not_read_is_refused_rather_than_emptied() {
    use tower::ServiceExt;

    let inner = axum::Router::new().fallback(axum::routing::any(|| async { "the surface" }));
    let mut units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(RefusingDispatch),
        operator_door(),
    )
    .await;
    let wrapped = mount(
        inner,
        busbar_kernel::teller::Kernel::new(),
        4,
        std::sync::Arc::new(busbar_core_admin::keys::KeyReplayCache::new()),
        move |dispatch| {
            units.admin.dispatch = dispatch;
            units
        },
    );

    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/admin/keys")
        .body(axum::body::Body::from(b"0123456789".to_vec()))
        .expect("the request builds");
    let response = wrapped
        .clone()
        .oneshot(charged_http_for_test(request).await)
        .await
        .expect("the router answers");
    assert_eq!(response.status(), 400);

    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/admin/keys")
        .header(axum::http::header::CONTENT_LENGTH, "10")
        .body(axum::body::Body::from(b"0123456789".to_vec()))
        .expect("the request builds");
    let response = wrapped
        .oneshot(charged_http_for_test(request).await)
        .await
        .expect("the router answers");
    assert_eq!(
        response.status(),
        200,
        "the request reached the surface below, which is where the cap is enforced"
    );
}

#[tokio::test]
async fn an_unreadable_amendment_is_told_what_the_body_must_carry() {
    let refused = Outcome::Refused(
        busbar_contract::caps::StepName::Route,
        ReasonCode::DecodeFailed,
    );
    let mut amend = a_request();
    amend.edit_for_test(|r| {
        r.method = "POST".to_string();
        r.path = "/api/v1/admin/ledger/amend-rate-history".to_string();
        r.body = br#"{"rate_card":{},"window":{}}"#.to_vec();
    });
    let answer = explained_answer(&amend, refused).expect("the amendment's refusal is explained");
    assert_eq!(answer.status, 400);
    assert_envelope(
        &answer.body,
        "BUSBAR-8105",
        "invalid_request",
        "malformed_body",
        "amend-rate-history: body must carry effective_from, reason, and rates and/or per_request_fee; rate_card/window is the pre-1.6.0 shape",
    );

    assert!(explained_answer(&a_request(), refused).is_none());
    let unavailable = Outcome::Failed(
        busbar_contract::caps::StepName::Route,
        ReasonCode::DurabilityUnavailable,
    );
    assert!(explained_answer(&amend, unavailable).is_none());
}

#[test]
fn a_refused_units_status_is_the_one_its_ending_earned() {
    let status = |reason| {
        answer_for(Outcome::Refused(
            busbar_contract::caps::StepName::Admit,
            reason,
        ))
    };
    assert_eq!(status(ReasonCode::DecodeFailed).status, 400);
    assert_eq!(status(ReasonCode::NoDestination).status, 404);
    assert_eq!(status(ReasonCode::InFlightCap).status, 429);
    assert_eq!(status(ReasonCode::OverBudget).status, 429);
    assert_eq!(status(ReasonCode::DurabilityUnavailable).status, 503);
    assert_eq!(status(ReasonCode::ScopeDenied).status, 403);
    for (reason, expected_status, code) in [
        (ReasonCode::Unauthenticated, 401, "unauthenticated"),
        (ReasonCode::BodyTooLarge, 413, "too_large"),
        (ReasonCode::RateLimited, 429, "rate_limited"),
        (ReasonCode::DeadlineExceeded, 504, "timeout"),
        (ReasonCode::PlanePanic, 502, "upstream_error"),
    ] {
        let expected = error_answer(expected_status, code);
        let expected = blind_to_request_id(expected);
        assert_eq!(
            blind_to_request_id(status(reason)),
            expected,
            "refusal {reason:?}"
        );
        assert_eq!(
            blind_to_request_id(answer_for(Outcome::Failed(
                busbar_contract::caps::StepName::Route,
                reason
            ))),
            expected,
            "failure {reason:?}"
        );
    }
    assert_eq!(
        blind_to_request_id(answer_for(Outcome::Completed)),
        blind_to_request_id(error_answer(500, "internal_error"))
    );

    assert_eq!(
        blind_to_request_id(answer_for(Outcome::Failed(
            busbar_contract::caps::StepName::Route,
            ReasonCode::DurabilityUnavailable
        ))),
        blind_to_request_id(error_answer(503, "unavailable"))
    );

    assert_envelope(
        &status(ReasonCode::NoDestination).body,
        "BUSBAR-8101",
        "not_found",
        "unknown_resource",
        "not_found",
    );
    assert_eq!(
        status(ReasonCode::NoDestination).headers,
        vec![("content-type".to_string(), "application/json".to_string())]
    );
}

#[test]
fn the_audit_doors_carry_no_credential_into_the_sealed_facts() {
    for ended in [
        Outcome::Completed,
        Outcome::Refused(
            busbar_contract::caps::StepName::Approve,
            ReasonCode::ScopeDenied,
        ),
    ] {
        let mut request = a_request();
        request.edit_for_test(|draft| draft.method = "PUT".to_string());
        request.edit_for_test(|draft| draft.path = "/api/v1/admin/config/settings".to_string());
        request.edit_for_test(|draft| {
            draft.credential = Some("sk-live-the-presented-secret".to_string())
        });
        let mut walk = AdminWalk::new(request);
        let _ = decode(&mut walk);
        let _ = verify(&mut walk, &PrincipalId::new("key_operator_7"));

        let facts = audit(&walk, &ended);
        assert!(
            !format!("{facts:?}").contains("sk-live-the-presented-secret"),
            "the presented credential reached the sealed facts"
        );
    }
}

#[tokio::test]
async fn the_formerly_irreducible_verbs_are_authorized_by_the_grant_alone() {
    let admin = crate::root::kernel::new_kernel().admin_verb_token();

    let under = async |path: &str, granted: VerbScope| -> Result<(), ReasonCode> {
        let binding = AdminBinding::new(Arc::new(AnsweringDispatch), operator_door());
        let mut request = a_request();
        request.edit_for_test(|draft| draft.method = "POST".to_string());
        request.edit_for_test(|draft| draft.path = path.to_string());

        request.edit_for_test(|draft| draft.body = b"{}".to_vec());
        let mut walk = AdminWalk::new(request);
        decode(&mut walk).expect("the plane's table declares this operation");
        walk.granted = Some(granted);
        route(&binding, None, &admin, &mut walk).await
    };

    for path in [
        "/api/v1/admin/chain-break",
        "/api/v1/admin/commit-upgrade",
        "/api/v1/admin/ledger/amend-rate-history",
    ] {
        assert_ne!(
            under(path, VerbScope::Full).await,
            Err(ReasonCode::ScopeDenied),
            "{path}: a grant that covers the verb was refused with no operator key configured"
        );
        assert_eq!(
            under(path, VerbScope::ReadOnly).await,
            Err(ReasonCode::ScopeDenied),
            "{path}: a grant that does not cover the verb was not refused"
        );
    }
}

fn a_door_answering(door: busbar_kernel::auth::AdminDoor) -> AdminDoorFn {
    Arc::new(move |_: &AdminRequest| {
        Box::pin(std::future::ready(busbar_kernel::auth::AdminVerdict::from(
            door.clone(),
        )))
    })
}

fn listed_door(named: &[&str], needs: Scope) -> busbar_kernel::auth::AdminDoor {
    busbar_kernel::auth::AdminDoor::Listed(
        busbar_contract::auth::Principal::from_id("acct:verb-listed"),
        busbar_contract::authz::Grants::of(needs),
        busbar_kernel::auth::VerbAllowList {
            rungs: busbar_contract::authz::Grants::default(),
            named: named.iter().map(|verb| verb.to_string()).collect(),
        },
    )
}

fn approved_under(
    door: busbar_kernel::auth::AdminDoor,
    method: &str,
    path: &str,
) -> Result<(), ReasonCode> {
    let binding = AdminBinding::new(Arc::new(AnsweringDispatch), a_door_answering(door));
    let mut request = a_request();
    request.edit_for_test(|draft| draft.method = method.to_string());
    request.edit_for_test(|draft| draft.path = path.to_string());
    let mut walk = AdminWalk::new(request);
    decode(&mut walk).expect("the plane's table declares this operation");
    let bindings = crate::root::auth_bindings::AuthBindings::without_directory();
    {
        let mut future = std::pin::pin!(authenticate(&binding, &bindings, &mut walk));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let std::task::Poll::Ready(answer) = std::future::Future::poll(future.as_mut(), &mut cx)
        else {
            panic!("this fixture is a ready door")
        };
        answer?;
    }
    approve(&walk)
}

async fn answered_under(
    door: busbar_kernel::auth::AdminDoor,
    request: AdminRequest,
) -> AdminAnswer {
    busbar_kernel::audit::auditlog::ensure_global_audit_stream_registered().await;
    let units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        a_door_answering(door),
    )
    .await;
    AdminNode::new(crate::root::kernel::new_kernel(), units)
        .answer(request)
        .await
}

#[tokio::test]
async fn a_verb_the_allow_list_names_is_admitted() {
    let door = || listed_door(&["post_keys", "get_audit"], Scope::Full);
    assert_eq!(
        approved_under(door(), "POST", "/api/v1/admin/keys"),
        Ok(()),
        "a mutation the list names is admitted"
    );
    assert_eq!(
        approved_under(door(), "GET", "/api/v1/admin/audit?limit=4"),
        Ok(()),
        "a read the list names is admitted"
    );
    assert_eq!(
        answered_under(door(), a_request()).await.status,
        200,
        "and the named read reaches its operation"
    );
}

#[tokio::test]
async fn a_verb_the_allow_list_does_not_name_is_refused_with_the_scope_answer() {
    // The scope refusal is audited (`admin.forbidden`) and a request whose audit row is
    // unconfirmed is answered unavailable: the actual audit owner must be present.
    let _app = an_application_whose_native_audit_owner_confirms_rows().await;
    let door = || listed_door(&["post_keys"], Scope::Full);
    assert_eq!(
        approved_under(door(), "POST", "/api/v1/admin/hooks"),
        Err(ReasonCode::ScopeDenied),
        "a mutation the list does not name is refused at approve"
    );
    assert_eq!(
        approved_under(door(), "GET", "/api/v1/admin/audit?limit=4"),
        Err(ReasonCode::ScopeDenied),
        "a read the list does not name is refused at approve"
    );
    let read = a_request();
    let refused = answered_under(door(), read.clone()).await;
    assert_eq!(
        blind_to_request_id(refused.clone()),
        blind_to_request_id(scope_answer(&read)),
        "the existing scope refusal"
    );
    assert_eq!(refused.status, 403);
    assert_envelope(
        &refused.body,
        "BUSBAR-8104",
        "forbidden",
        "insufficient_scope",
        "insufficient scope: this endpoint requires `read-only`",
    );
    let mut mutation = a_request();
    mutation.edit_for_test(|r| {
        r.method = "POST".to_string();
        r.path = "/api/v1/admin/hooks".to_string();
    });
    assert_eq!(
        blind_to_request_id(answered_under(door(), mutation.clone()).await),
        blind_to_request_id(scope_answer(&mutation)),
        "a mutation the list does not name is answered with the scope it needed"
    );
}

#[test]
fn a_rung_held_whole_beside_a_list_admits_exactly_as_full() {
    let full = || {
        busbar_kernel::auth::AdminDoor::Identified(
            busbar_contract::auth::Principal::from_id("acct:verb-listed"),
            busbar_contract::authz::Grants::of(Scope::Full),
        )
    };
    let whole = || {
        busbar_kernel::auth::AdminDoor::Listed(
            busbar_contract::auth::Principal::from_id("acct:verb-listed"),
            busbar_contract::authz::Grants::of(Scope::Full),
            busbar_kernel::auth::VerbAllowList {
                rungs: busbar_contract::authz::Grants::of(Scope::Full),
                named: ["get_audit".to_string()].into_iter().collect(),
            },
        )
    };
    for (method, path) in [
        ("POST", "/api/v1/admin/hooks"),
        ("POST", "/api/v1/admin/keys"),
        ("GET", "/api/v1/admin/audit?limit=4"),
    ] {
        assert_eq!(
            approved_under(full(), method, path),
            Ok(()),
            "{method} {path}"
        );
        assert_eq!(
            approved_under(whole(), method, path),
            approved_under(full(), method, path),
            "{method} {path}: a full rung held whole admits exactly as `full` does"
        );
    }
}

#[tokio::test]
async fn a_grant_with_no_verbs_key_is_decided_by_its_rung_as_before() {
    // The scope refusal is audited (`admin.forbidden`) and a request whose audit row is
    // unconfirmed is answered unavailable: the actual audit owner must be present.
    let _app = an_application_whose_native_audit_owner_confirms_rows().await;
    let rung = |scope: Scope| {
        busbar_kernel::auth::AdminDoor::Identified(
            busbar_contract::auth::Principal::from_id("acct:verb-listed"),
            busbar_contract::authz::Grants::of(scope),
        )
    };
    let read = "/api/v1/admin/audit?limit=4";
    let mutation = "/api/v1/admin/hooks";
    assert_eq!(approved_under(rung(Scope::ReadOnly), "GET", read), Ok(()));
    assert_eq!(
        approved_under(rung(Scope::ReadOnly), "POST", mutation),
        Err(ReasonCode::ScopeDenied)
    );
    assert_eq!(approved_under(rung(Scope::Full), "GET", read), Ok(()));
    assert_eq!(approved_under(rung(Scope::Full), "POST", mutation), Ok(()));
    let mut refused = a_request();
    refused.edit_for_test(|r| {
        r.method = "POST".to_string();
        r.path = mutation.to_string();
    });
    assert_eq!(
        blind_to_request_id(answered_under(rung(Scope::ReadOnly), refused.clone()).await),
        blind_to_request_id(scope_answer(&refused))
    );
}

#[test]
fn every_row_the_plane_decodes_names_a_verb_the_unit_knows() {
    let mut unmatched = Vec::new();
    for row in busbar_core_admin::admin_codec::verbs::table() {
        if kernel_verb(&row).is_none() {
            unmatched.push(row.verb);
        }
    }
    assert!(
        unmatched.is_empty(),
        "rows with no kernel verb: {unmatched:?}"
    );
}

#[test]
fn the_legacy_audit_read_is_read_only_in_the_kernel() {
    assert!(
        busbar_kernel::admin::scope::admin_required_scope("GET", "/api/v1/admin/audit")
            == Scope::ReadOnly
    );
}

#[test]
fn the_two_spellings_of_the_scope_split_agree() {
    assert_eq!(scope_as_verb_scope(Scope::ReadOnly), VerbScope::ReadOnly);
    assert_eq!(scope_as_verb_scope(Scope::Full), VerbScope::Full);
    assert!(VerbScope::Full.allows(VerbScope::ReadOnly));
    assert!(!VerbScope::ReadOnly.allows(VerbScope::Full));
}

#[tokio::test]
async fn a_replayed_idempotency_key_answers_the_first_answers_bytes() {
    let store = crate::root::real_store::admin_scoped().await;
    let held = Arc::clone(&store);
    let replay_store: bound::ReplayStore = Arc::new(move || Some(Arc::clone(&held)));
    let request = AdminRequest::test_fixture(crate::root::units_admin::TestAdminRequest {
        method: "POST".to_string(),
        path: "/api/v1/admin/commit-upgrade".to_string(),
        credential: None,
        headers: vec![("idempotency-key".to_string(), "idem-1".to_string())],
        body: br#"{"version":"once"}"#.to_vec(),
        at: 1_700_000_000,
        unit: a_fresh_unit(),
    });
    let minted = std::sync::atomic::AtomicUsize::new(0);

    let mint = || async {
        let n = minted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(bound::EffectAnswer::applied(AdminAnswer {
            status: 201,
            headers: vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("location".to_string(), format!("/api/v1/admin/keys/vk_{n}")),
            ],
            body: format!(r#"{{"id":"vk_{n}","secret":"once-{n}"}}"#).into_bytes(),
        }))
    };
    let first_answer = AdminAnswer {
        status: 201,
        headers: vec![
            ("content-type".to_string(), "application/json".to_string()),
            (
                "location".to_string(),
                "/api/v1/admin/keys/vk_0".to_string(),
            ),
        ],
        body: br#"{"id":"vk_0","secret":"once-0"}"#.to_vec(),
    };
    let node = bound::ReplayCache::new();
    let ask = async |cache: &bound::ReplayCache| {
        bound::replayable(
            cache,
            Some(&replay_store),
            bound::ReplayScope {
                verb: KernelVerb::CommitUpgrade,
                actor: "operator",
            },
            &request,
            request.body(),
            None,
            bound::ReplayContext::None,
            mint,
        )
        .await
        .expect("the write answers")
    };

    let first = ask(&node).await;
    assert_eq!(first, first_answer, "the first call runs and answers");
    let again = ask(&node).await;
    let restarted = ask(&bound::ReplayCache::new()).await;
    let sibling = ask(&bound::ReplayCache::new()).await;
    for (who, replayed) in [
        ("the same node", &again),
        ("a restarted node", &restarted),
        ("another node", &sibling),
    ] {
        assert_eq!(replayed.status, first.status, "{who}: the first status");
        let mut marked = first.headers.clone();
        marked.push(("idempotent-replayed".to_string(), "true".to_string()));
        assert_eq!(
            replayed.headers, marked,
            "{who}: the first headers, marked as replayed (r3 §4.6)"
        );
        assert_eq!(replayed.body, first.body, "{who}: the first body's bytes");
    }
    assert_eq!(
        minted.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the one-time secret was minted once"
    );
}

/// A back-dated correction out-ranks earlier entries, so a client that lost the answer and retries
/// with the same `Idempotency-Key` must be answered the first answer and append nothing: neither a
/// second correction, nor (after a newer correction landed) the stale rates over the newer ones.
#[tokio::test]
async fn a_replayed_amendment_key_appends_nothing_and_answers_the_first_answer() {
    let history: &'static crate::root::kernel::RootHistory =
        Box::leak(Box::new(a_seeded_history()));
    let book = a_memory_book().await;
    let journal = Arc::new(a_journal_over(&book));
    let store = crate::root::real_store::admin_scoped().await;
    let replay_store: bound::ReplayStore = Arc::new(move || Some(Arc::clone(&store)));
    let admin = crate::root::kernel::new_kernel().admin_verb_token();
    let amend = |key: &str, body: Vec<u8>| {
        let mut request = a_request();
        request.edit_for_test(|draft| {
            draft.method = "POST".into();
            draft.path = "/api/v1/admin/ledger/amend-rate-history".into();
            draft.headers = vec![("idempotency-key".into(), key.into())];
            draft.body = body;
            draft.at = ARRIVED;
        });
        request
    };
    let ask = async |cache: Arc<bound::ReplayCache>, request: &AdminRequest| {
        let governance = CoreGovernance::new(
            Arc::new(RefusingDispatch),
            Arc::new(UnopenedLedger),
            None,
            KernelVerb::AmendRateHistory,
            request.clone(),
        )
        .amending(Some(Arc::clone(&journal)), an_attribution())
        .correcting(history)
        .replaying(cache, Some(Arc::clone(&replay_store)));
        busbar_core_admin::governance::Governance::execute_new_verb(
            &governance,
            KernelVerb::AmendRateHistory,
            &admin,
            request.body(),
        )
        .await
        .unwrap_or_else(|refused| {
            panic!("the production caller answers a keyed amendment, refused {refused:?}")
        })
    };
    let input_price = || {
        let pinned = history.pin().expect("the history is present");
        let view = pinned.view();
        let (_, card) = view
            .rate_card_at(5_000)
            .expect("the corrected window is priced");
        card.lane_pricing("gpt").class_price("input")
    };
    let cache = Arc::new(bound::ReplayCache::new());
    let first_request = amend("amend-march", a_correction_body());

    let first = ask(Arc::clone(&cache), &first_request).await;
    assert_eq!(
        first.status,
        200,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    assert_eq!(history.len(), 2, "the first call appends one correction");
    assert_eq!(
        input_price(),
        busbar_kernel_ledger::cost::ClassPrice::Nanos(1_000)
    );
    let sealed = journal.sealed_through();

    let mut marked = first.headers.clone();
    marked.push((bound::REPLAYED_HEADER.to_string(), "true".to_string()));
    let assert_replayed = |who: &str, replayed: &AdminAnswer, entries: usize| {
        assert_eq!(replayed.status, first.status, "{who}: the first status");
        assert_eq!(
            replayed.headers, marked,
            "{who}: the first headers, marked replayed"
        );
        assert_eq!(replayed.body, first.body, "{who}: the first body's bytes");
        assert_eq!(history.len(), entries, "{who}: a replay appends nothing");
        assert_eq!(
            journal.sealed_through(),
            sealed,
            "{who}: a replay seals no second amendment record"
        );
    };

    let again = ask(Arc::clone(&cache), &first_request).await;
    assert_replayed("the same node", &again, 2);
    let restarted = ask(Arc::new(bound::ReplayCache::new()), &first_request).await;
    assert_replayed("a restarted node", &restarted, 2);

    let newer = ask(
        Arc::clone(&cache),
        &amend(
            "amend-march-again",
            a_body(json::json!({
                "effective_from": 0,
                "effective_until": 86_400_000,
                "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": 3.0 } ],
                "reason": "vendor re-issued the March price sheet",
            })),
        ),
    )
    .await;
    assert_eq!(
        newer.status,
        200,
        "{}",
        String::from_utf8_lossy(&newer.body)
    );
    assert_eq!(
        history.len(),
        3,
        "a newer correction under its own key applies"
    );
    let newer_price = busbar_kernel_ledger::cost::ClassPrice::Nanos(3_000);
    assert_eq!(input_price(), newer_price);
    let sealed = journal.sealed_through();
    let late = ask(Arc::clone(&cache), &first_request).await;
    assert_eq!(late.status, first.status, "a late retry: the first status");
    assert_eq!(
        late.body, first.body,
        "a late retry: the first body's bytes"
    );
    assert_eq!(
        history.len(),
        3,
        "a late retry does not append a correction"
    );
    assert_eq!(
        input_price(),
        newer_price,
        "a late retry keeps the newer rate"
    );
    assert_eq!(
        journal.sealed_through(),
        sealed,
        "a late retry seals nothing"
    );

    let other = ask(
        Arc::clone(&cache),
        &amend(
            "amend-march",
            a_body(json::json!({
                "effective_from": 0,
                "effective_until": 86_400_000,
                "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": 9.0 } ],
                "reason": "a different correction under a used key",
            })),
        ),
    )
    .await;
    assert_eq!(
        other.status,
        409,
        "{}",
        String::from_utf8_lossy(&other.body)
    );
    assert!(
        String::from_utf8_lossy(&other.body).contains("idempotency_mismatch"),
        "{}",
        String::from_utf8_lossy(&other.body)
    );
    assert_eq!(
        history.len(),
        3,
        "a different body under a used key appends nothing"
    );
    assert_eq!(journal.sealed_through(), sealed, "and seals nothing");
}

struct AnsweringDispatch;

#[async_trait::async_trait]
impl AdminDispatch for AnsweringDispatch {
    async fn execute(&self, _verb: KernelVerb, _request: &AdminRequest) -> AdminAnswer {
        AdminAnswer {
            status: 200,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: br#"{"entries":[]}"#.to_vec(),
        }
    }
}

struct Denylist(bool);

impl busbar_kernel_identity::RevocationView for Denylist {
    fn is_revoked(&self, _credential: &str) -> bool {
        self.0
    }
}

fn a_door_that_identifies_the_operator() -> AdminDoorFn {
    door_identifying(
        "admin-token",
        busbar_kernel::config::operator_principal_id(),
    )
}

async fn answer_under_denylist(revoked: bool) -> AdminAnswer {
    let units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        a_door_that_identifies_the_operator(),
    )
    .await
    .with_auth_bindings(crate::root::auth_bindings::AuthBindings::new(Arc::new(
        Denylist(revoked),
    )));
    AdminNode::new(crate::root::kernel::new_kernel(), units)
        .answer(a_request())
        .await
}

#[tokio::test]
async fn a_revoked_credential_is_refused_before_the_operation_runs() {
    assert_eq!(
        answer_under_denylist(false).await.status,
        200,
        "a credential on nobody's denylist reaches the operation"
    );
    let refused = answer_under_denylist(true).await;
    assert_eq!(
        blind_to_request_id(refused),
        blind_to_request_id(door_answer()),
        "a credential the node took away is the door's answer, written and not re-run"
    );
}

async fn answer_at_the_closed_door(door: AdminDoorFn, credential: Option<&str>) -> AdminAnswer {
    let units = crate::root::kernel::ProductionUnits::admin_only(Arc::new(AnsweringDispatch), door)
        .await
        .with_auth_bindings(crate::root::auth_bindings::AuthBindings::new(Arc::new(
            Denylist(false),
        )));
    let mut request = a_request();
    request.edit_for_test(|draft| draft.credential = credential.map(str::to_string));
    AdminNode::new(crate::root::kernel::new_kernel(), units)
        .answer(request)
        .await
}

#[tokio::test]
async fn authoritative_admin_door_awaits_before_revocation_and_approval() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = calls.clone();
    let door: AdminDoorFn = Arc::new(move |_: &AdminRequest| {
        let calls = calls.clone();
        Box::pin(async move {
            tokio::task::yield_now().await;
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            busbar_kernel::auth::AdminDoor::Identified(
                busbar_contract::auth::Principal::from_id(
                    busbar_kernel::config::operator_principal_id(),
                ),
                busbar_contract::authz::Grants::of(Scope::Full),
            )
            .into()
        })
    });
    assert_eq!(
        answer_at_the_closed_door(door.clone(), Some("credential"))
            .await
            .status,
        200
    );
    let units = crate::root::kernel::ProductionUnits::admin_only(Arc::new(AnsweringDispatch), door)
        .await
        .with_auth_bindings(crate::root::auth_bindings::AuthBindings::new(Arc::new(
            Denylist(true),
        )));
    let mut request = a_request();
    request.edit_for_test(|draft| draft.credential = Some("credential".into()));
    let answer = AdminNode::new(crate::root::kernel::new_kernel(), units)
        .answer(request)
        .await;
    assert_eq!(answer.status, 401);
    assert_eq!(observed.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_wrong_or_absent_credential_is_refused_at_the_door() {
    assert_eq!(
        answer_at_the_closed_door(a_door_that_identifies_the_operator(), Some("admin-token"))
            .await
            .status,
        200,
        "the control must actually be admitted, or the refusals below prove only that the fixture \
         refuses everything"
    );

    let wrong = answer_at_the_closed_door(
        a_door_that_identifies_the_operator(),
        Some("not-the-admin-token"),
    )
    .await;
    assert_eq!(
        blind_to_request_id(wrong.clone()),
        blind_to_request_id(door_answer()),
        "a credential no arm of the chain identifies must be the door's answer"
    );
    assert_eq!(wrong.status, 401, "and that answer's status is the door's");

    let absent = answer_at_the_closed_door(a_door_that_identifies_the_operator(), None).await;
    assert_eq!(
        blind_to_request_id(absent.clone()),
        blind_to_request_id(door_answer()),
        "a caller who presented NO credential must be the door's answer — this is the arm a step \
         that never reads `request.credential()` cannot produce"
    );
    assert_eq!(absent.status, 401, "and that answer's status is the door's");
}

#[tokio::test]
async fn the_refusal_the_loop_hands_back_is_the_frozen_envelope_byte_for_byte() {
    let absent = answer_at_the_closed_door(a_door_that_identifies_the_operator(), None).await;
    assert_eq!(absent.status, 401);
    assert_envelope(
        &absent.body,
        "BUSBAR-8102",
        "unauthorized",
        "credential_invalid",
        "missing or invalid admin credential (Bearer)",
    );
    assert_eq!(
        absent.headers,
        vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("www-authenticate".to_string(), "Bearer".to_string()),
        ],
        "the refused caller receives the JSON envelope and supported authentication challenge"
    );
}

#[tokio::test]
async fn a_caller_the_door_identifies_as_somebody_else_is_answered_with_the_scope_it_needed() {
    // The refusal of an identified caller is audited (`admin.forbidden`) and a request whose audit
    // row is unconfirmed is answered unavailable: the actual audit owner must be present.
    let _app = an_application_whose_native_audit_owner_confirms_rows().await;
    let door = door_identifying("a-tenants-token", "acct:not-the-operator");
    let refused = answer_at_the_closed_door(door, Some("a-tenants-token")).await;
    assert_eq!(
        refused.status, 403,
        "an identified caller with no grant is the authorization ending, not the door's"
    );
    assert_ne!(
        refused,
        door_answer(),
        "and it is not the door's answer: the two endings must stay distinguishable"
    );
    assert_envelope(
        &refused.body,
        "BUSBAR-8104",
        "forbidden",
        "insufficient_scope",
        "insufficient scope: this endpoint requires `read-only`",
    );
}

/// THREAT_MODEL.md:135 (T3, narrowed: "A key must never reach a log, a host it is not for, or any
/// client but the one it is issued to"), for the operator admin token: presented on the admin
/// listener and admitted, presented and refused at the door, and presented in the retired header
/// (refused 401 and audited `admin.retired_header` by name only, admin_mount.rs:653-701), the token
/// is in no log line of a TRACE capture shown to work, in no admin answer (status, headers or body)
/// and in no audit row on the ring, a row the retired-header refusal is shown to have written.
#[tokio::test]
async fn the_operator_admin_token_is_in_no_log_line_answer_or_audit_row_admitted_or_refused() {
    const SECRET: &str = "operator-admin-token-canary-5c2e91d7a0b4";
    let _app = an_application_whose_native_audit_owner_confirms_rows().await;
    let retired = retired_header().expect("the distribution states the retired header");

    // Every line of every level the three requests log, captured while they run (this test's
    // runtime is current-thread, so the requests and the tasks they spawn log on this thread).
    #[derive(Clone, Default)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Captured::default();
    let writer = captured.clone();
    let capture = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish(),
    );
    tracing::callsite::rebuild_interest_cache();

    let admitted = answer_at_the_closed_door(
        door_identifying(SECRET, busbar_kernel::config::operator_principal_id()),
        Some(SECRET),
    )
    .await;
    let refused = answer_at_the_closed_door(
        door_identifying(
            "some-other-admin-token",
            busbar_kernel::config::operator_principal_id(),
        ),
        Some(SECRET),
    )
    .await;
    let units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        door_identifying(SECRET, busbar_kernel::config::operator_principal_id()),
    )
    .await
    .with_auth_bindings(crate::root::auth_bindings::AuthBindings::new(Arc::new(
        Denylist(false),
    )));
    let mut request = a_request();
    request.edit_for_test(|draft| {
        draft.credential = None;
        draft
            .headers
            .push((retired.to_string(), SECRET.to_string()));
    });
    let in_the_retired_header = AdminNode::new(crate::root::kernel::new_kernel(), units)
        .answer(request)
        .await;
    drop(capture);
    busbar_kernel::audit::auditlog::flush_pending()
        .await
        .expect("native audit publication");

    assert_eq!(
        admitted.status, 200,
        "the control: the token is the operator's, so the door admits it"
    );
    assert_eq!(
        refused.status, 401,
        "a door that does not know it refuses it"
    );
    assert_eq!(
        in_the_retired_header.status, 401,
        "the retired header is refused"
    );
    let envelope: json::Value =
        json::parse_value(&in_the_retired_header.body).expect("the envelope is JSON");
    assert_eq!(
        envelope["error"]["message"].as_str(),
        Some(retired_header_message().as_str()),
        "the retired header's own refusal answered: {envelope}"
    );
    for (which, answer) in [
        ("admitted", &admitted),
        ("refused", &refused),
        ("retired header", &in_the_retired_header),
    ] {
        let body = String::from_utf8_lossy(&answer.body);
        assert!(
            !body.contains(SECRET),
            "the {which} answer's body carries the token: {body}"
        );
        assert!(
            answer
                .headers
                .iter()
                .all(|(name, value)| !name.contains(SECRET) && !value.contains(SECRET)),
            "the {which} answer's headers carry the token: {:?}",
            answer.headers
        );
    }

    let logged = String::from_utf8_lossy(
        &captured
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
    .into_owned();
    assert!(
        logged.contains("presented the retired header"),
        "the capture works: the retired header's own WARN line is in it:\n{logged}"
    );
    assert!(
        !logged.contains(SECRET),
        "a log line carries the operator admin token:\n{logged}"
    );

    let rows = busbar_kernel::audit::auditlog::AUDIT_LOG.list_filtered(0, usize::MAX, None, None);
    assert!(
        rows.iter().any(|row| row.action == RETIRED_HEADER_ACTION),
        "the audit search works: the retired header's refusal row is on the ring"
    );
    for row in &rows {
        let shown = format!("{row:?}");
        assert!(
            !shown.contains(SECRET),
            "an audit row carries the operator admin token: {shown}"
        );
    }
}

fn a_bound_unit(request: AdminRequest) -> AdminWalk {
    let mut walk = AdminWalk::new(request);

    let _ = decode(&mut walk);
    walk
}

#[tokio::test]
async fn the_admin_listener_is_exempt_from_the_cap_the_data_listener_is_refused_at() {
    use busbar_contract::caps::{OriginKind, StepName};
    use busbar_kernel::inflight::{arrival_hold, cap_refusal_step, Enter, InFlight};

    let real = real_admin_dispatch().await;
    let door = real.door();
    let request = real.authenticated_request();
    let units =
        crate::root::kernel::ProductionUnits::admin_only(Arc::new(real.dispatch), door).await;
    let node = AdminNode::new(crate::root::kernel::new_kernel(), units);
    let full = InFlight::new(0);
    assert_eq!(full.cap(), 0, "a table with no room");

    let entering = Enter {
        key: UnitKey::new(9_000),
        origin: OriginKind::Client,
        session: None,
        admin_listener: false,
        zero_hold_tick: false,
        now: 0,
        arrival: arrival_hold(
            &node.kernel,
            &node.units.arrival_door,
            PrincipalId::new("caller"),
            node.kernel.next_call(),
        ),
    };
    let Err(refused) = full.insert(entering) else {
        panic!("a table with no room admits nothing that is under the cap");
    };
    assert_eq!(refused.reason, ReasonCode::InFlightCap);
    assert_eq!(refused.step, StepName::Arrival);
    assert_eq!(refused.step, cap_refusal_step(OriginKind::Client));
    let handed_back = refused.hold;
    assert_eq!(
        handed_back.principal(),
        &PrincipalId::new("caller"),
        "the refused unit's hold comes back to its caller, untouched"
    );

    let key = UnitKey::new(request.request.unit);
    let admitted = full
        .insert(Enter {
            key,
            origin: OriginKind::Client,
            session: None,
            admin_listener: true,
            zero_hold_tick: false,
            now: 0,
            arrival: arrival_hold(
                &node.kernel,
                &node.units.arrival_door,
                PrincipalId::new("admin"),
                node.kernel.next_call(),
            ),
        })
        .expect("the administrative request is exempt on the same zero-cap table");
    assert_eq!(admitted.key(), key);
    assert_eq!(full.len(), 1, "the admitted unit is actually retained");
    // The request's WARN-and-above lines, captured for as long as it runs (this test's runtime is
    // current-thread, so the request and the tasks it spawns log on this thread): two refusing
    // gates share one body text, and only their WARN line (the door's no-verdict, the claim's
    // refusal) tells them apart.
    #[derive(Clone, Default)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Captured::default();
    let writer = captured.clone();
    let capture = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish(),
    );
    tracing::callsite::rebuild_interest_cache();
    let answer = request.answered_by(&node).await;
    drop(capture);
    let logged = String::from_utf8_lossy(
        &captured
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
    .into_owned();
    // Every 503 on this path is a different gate (audit place, audit Store, auth no-verdict, claim,
    // audit publication, dispatch): the body names which one refused, the WARN lines the rest.
    assert_eq!(
        answer.status,
        200,
        "the admin listener answers while shedding; it answered headers {:?} body {}; \
         WARN lines during the request:\n{}",
        answer.headers,
        String::from_utf8_lossy(&answer.body),
        logged
    );
    assert_ne!(answer, unavailable_answer());
    assert_ne!(
        answer,
        answer_for(Outcome::Refused(StepName::Arrival, ReasonCode::InFlightCap)),
        "the answer is the request's own, not the gate's refusal"
    );
    let document: json::Value = json::parse_value(&answer.body).expect("audit JSON");
    assert!(
        document["items"].is_array(),
        "the real audit handler answered"
    );
    drop(
        full.remove(key)
            .expect("release the admitted administrative unit"),
    );
    drop(admitted);
    assert!(full.is_empty());
}

#[test]
fn a_verb_the_table_never_named_has_nowhere_to_go_and_a_resolved_one_has_nowhere_priced() {
    let principal = PrincipalId::new("admin");

    let mut unknown = a_request();
    unknown.edit_for_test(|r| {
        r.path = "/api/v1/admin/not-a-real-operation".to_string();
    });
    let mut walk = a_bound_unit(unknown);
    assert!(
        walk.verb.is_none(),
        "the fixture must be a path the table never resolved"
    );
    assert_eq!(
        verify(&mut walk, &principal),
        Err(ReasonCode::NoDestination),
        "a verb that resolved to nothing has nowhere to go"
    );

    let mut walk = a_bound_unit(a_request());
    assert!(
        walk.verb.is_some(),
        "the fixture must be a path the table did resolve"
    );
    assert_eq!(
        verify(&mut walk, &principal),
        Ok(()),
        "a resolved verb has somewhere to go"
    );
}

#[test]
fn the_audit_doors_seal_the_resolved_class_and_append_to_no_ring() {
    let mut mutating = a_request();
    mutating.edit_for_test(|r| {
        r.method = "POST".to_string();
        r.path = "/api/v1/admin/plane-record-write".to_string();
    });
    let mut walk = a_bound_unit(mutating.clone());
    let resolved = walk
        .verb
        .expect("the plane-record write is a row the table names");
    assert!(!resolved.read_only, "the fixture must be a mutation");
    walk.principal = Some(PrincipalId::new(AN_IDENTIFIED_OPERATOR));
    let facts = audit(&walk, &Outcome::Completed);
    assert_eq!(facts.op_class, resolved.op_class());
    assert_eq!(facts.finish, busbar_contract::unit::FinishClass::Complete);

    let walk = a_bound_unit(a_request());
    let read = walk
        .verb
        .expect("the audit listing is a row the table names");
    assert!(read.read_only, "the fixture must be a read");
    let facts = audit(&walk, &Outcome::Completed);
    assert_eq!(facts.op_class, read.op_class());
    assert_ne!(
        facts.op_class,
        resolved.op_class(),
        "a read and a write seal under two classes"
    );

    for identified in [true, false] {
        let mut walk = a_bound_unit(mutating.clone());
        if identified {
            walk.principal = Some(PrincipalId::new(AN_IDENTIFIED_OPERATOR));
        }
        let facts = audit(
            &walk,
            &Outcome::Refused(
                busbar_contract::caps::StepName::Admit,
                ReasonCode::OverBudget,
            ),
        );
        assert_eq!(facts.op_class, resolved.op_class());
        assert_eq!(facts.finish, busbar_contract::unit::FinishClass::Error);
    }
}

fn the_one_rings_rows_by(principal: &str) -> Vec<busbar_kernel::audit_ring::AuditEntry> {
    busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, usize::MAX, None, None)
        .into_iter()
        .filter(|entry| entry.principal == principal)
        .collect()
}

async fn an_application_whose_native_audit_owner_confirms_rows(
) -> std::sync::Arc<busbar_kernel::state::App> {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual Store library reads");
    let directory = crate::root::test_plugins::scratch(&format!(
        "admin-unit-{}",
        busbar_kernel::door::op_id().counter(),
    ));
    let archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let operator = crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        &json::json!({
            "providers": {},
            "auth": {"chain": [], "admin_auth": [operator]},
            "identity-providers": {operator: {"module": operator, "settings": {"sha256": busbar_kernel::test_hooks::operator::SETTINGS_SHA256}}},
            "store": {"module": module, "settings": settings},
            "advanced": {},
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the real admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the real admin deployment resolves");
    let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
        as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (built, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        crate::root::test_plugins::trusted_config(&directory),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the product builds the actual admin application");
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        limits.stage_boot();
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                built
                    .governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured Store exposes canonical persistence"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("the canonical rate history binds");
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the actual configured Store boots its initial rate history");
    }
    limits
        .keep()
        .await
        .expect("the real application limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = std::sync::Arc::new(built);
    busbar_kernel::audit::auditlog::register_test_audit_stream(&app).await;
    app
}

#[tokio::test]
async fn one_admin_unit_seals_exactly_one_entry_on_the_one_ring_and_a_read_seals_none() {
    const WHO: &str = "operator-cifollow-one-entry";

    let _app = an_application_whose_native_audit_owner_confirms_rows().await;
    let linked = |entry: &busbar_kernel::audit_ring::AuditEntry| {
        let ring =
            busbar_kernel::audit::auditlog::AUDIT_LOG.list_filtered(0, usize::MAX, None, None);
        let at = ring
            .iter()
            .position(|e| e.seq == entry.seq)
            .expect("the entry just sealed is on the ring");
        assert!(!entry.hash.is_empty(), "the entry carries its digest");
        if let Some(before) = ring.get(at + 1) {
            assert_eq!(
                entry.prev_hash, before.hash,
                "the entry is chained to the one before it"
            );
        }
    };
    let mutating = |path: &str| {
        let mut request = a_request();
        request.edit_for_test(|draft| draft.method = "POST".to_string());
        request.edit_for_test(|draft| draft.path = path.to_string());
        request
    };

    let mut walk = a_bound_unit(mutating("/api/v1/admin/plane-record-write"));
    let resolved = walk
        .verb
        .expect("the plane-record write is a row the table names");
    assert!(!resolved.read_only, "the fixture must be a mutation");
    walk.principal = Some(PrincipalId::new(WHO));
    walk.answer = Some(AdminAnswer {
        status: 204,
        headers: Vec::new(),
        body: Vec::new(),
    });
    let before = the_one_rings_rows_by(WHO).len();
    let _ = audit(&walk, &Outcome::Completed);
    busbar_kernel::audit::auditlog::flush_pending()
        .await
        .expect("native audit publication");
    let rows = the_one_rings_rows_by(WHO);
    assert_eq!(rows.len(), before + 1, "one unit, one entry");
    assert_eq!(rows[0].action, resolved.verb);
    assert_eq!(rows[0].outcome, busbar_kernel::audit_ring::OUTCOME_APPLIED);
    assert!(
        !rows[0].principal.contains("admin-token"),
        "the entry names the identity, never the presented credential"
    );
    linked(&rows[0]);

    let mut walk = a_bound_unit(a_request());
    assert!(
        walk.verb
            .expect("the audit listing is a row the table names")
            .read_only,
        "the fixture must be a read"
    );
    walk.principal = Some(PrincipalId::new(WHO));
    let before = the_one_rings_rows_by(WHO).len();
    let _ = audit(&walk, &Outcome::Completed);
    busbar_kernel::audit::auditlog::flush_pending()
        .await
        .expect("native audit publication");
    assert_eq!(
        the_one_rings_rows_by(WHO).len(),
        before,
        "a read is not a mutation"
    );

    let mut walk = a_bound_unit(mutating("/api/v1/admin/keys"));
    assert!(
        !walk
            .verb
            .expect("the key mint is a row the table names")
            .read_only,
        "the fixture must be a mutation"
    );
    walk.principal = Some(PrincipalId::new(WHO));
    let before = the_one_rings_rows_by(WHO).len();
    let _ = audit(&walk, &Outcome::Completed);
    busbar_kernel::audit::auditlog::flush_pending()
        .await
        .expect("native audit publication");
    assert_eq!(
        the_one_rings_rows_by(WHO).len(),
        before,
        "the handler's row is the one row; the step writes no second copy"
    );

    let mut walk = a_bound_unit(mutating("/api/v1/admin/plane-record-write"));
    walk.principal = Some(PrincipalId::new(WHO));
    let before = the_one_rings_rows_by(WHO).len();
    let _ = audit(
        &walk,
        &Outcome::Refused(
            busbar_contract::caps::StepName::Admit,
            ReasonCode::OverBudget,
        ),
    );
    busbar_kernel::audit::auditlog::flush_pending()
        .await
        .expect("native audit publication");
    let rows = the_one_rings_rows_by(WHO);
    assert_eq!(rows.len(), before + 1, "the attempt is on the chain");
    assert_eq!(rows[0].action, resolved.verb);
    assert_eq!(rows[0].outcome, busbar_kernel::audit_ring::OUTCOME_REJECTED);
    linked(&rows[0]);
}

const AN_IDENTIFIED_OPERATOR: &str = "operator-alice";

#[tokio::test]
async fn each_recovery_verb_reaches_the_store_and_a_refusing_store_is_the_answer() {
    /// A store that records what reached it and refuses it.
    #[derive(Debug, Default)]
    struct RecordingStore(Mutex<Vec<String>>);

    impl busbar_kernel::persistence::recovery_api::Store for RecordingStore {
        fn chain_break<'a>(
            &'a self,
            _admin: &'a busbar_contract::caps::Grant<busbar_contract::caps::AdminVerb>,
        ) -> busbar_kernel::persistence::recovery_api::StoreCall<'a> {
            Box::pin(async move {
                self.0.lock().unwrap().push("chain_break".to_string());
                Err(busbar_kernel::persistence::recovery_api::StoreError::Failed)
            })
        }
    }

    struct NeverDispatched;
    #[async_trait::async_trait]
    impl AdminDispatch for NeverDispatched {
        async fn execute(&self, verb: KernelVerb, _request: &AdminRequest) -> AdminAnswer {
            panic!("a recovery verb reached the governance seam: {verb:?}");
        }
    }

    let admin = crate::root::kernel::new_kernel().admin_verb_token();

    for (path, body, reached) in [("/api/v1/admin/chain-break", "{}", "chain_break")] {
        let store = Arc::new(RecordingStore::default());
        let binding = AdminBinding::new(Arc::new(NeverDispatched), operator_door());
        let mut request = a_request();
        request.edit_for_test(|draft| draft.method = "POST".to_string());
        request.edit_for_test(|draft| draft.path = path.to_string());
        request.edit_for_test(|draft| draft.body = body.as_bytes().to_vec());
        let mut walk = AdminWalk::new(request);
        decode(&mut walk).unwrap_or_else(|_| panic!("{path} is a row the plane's table declares"));
        walk.granted = Some(VerbScope::Full);

        let outcome = route(
            &binding,
            Some(Arc::clone(&store)
                as Arc<
                    dyn busbar_kernel::persistence::recovery_api::Store + Send + Sync,
                >),
            &admin,
            &mut walk,
        )
        .await;

        assert_eq!(
            store.0.lock().unwrap().as_slice(),
            [reached.to_string()],
            "{path} did not reach the store method it names"
        );
        assert_eq!(
            outcome.err(),
            Some(ReasonCode::DurabilityUnavailable),
            "{path} did not surface the refusing store's refusal"
        );
    }
}

/// Aikido 1074606954 (#108): chain-break is a durable write like the other
/// mutating verbs, so it passes the current-authority effect admission first (docs/admin-api.md).
/// An admin whose authority was revoked after the request was admitted reaches no store method.
#[tokio::test]
async fn a_recovery_verb_is_refused_when_current_authority_no_longer_admits_the_effect() {
    #[derive(Debug, Default)]
    struct RecordingStore(Mutex<Vec<String>>);

    impl busbar_kernel::persistence::recovery_api::Store for RecordingStore {
        fn chain_break<'a>(
            &'a self,
            _admin: &'a busbar_contract::caps::Grant<busbar_contract::caps::AdminVerb>,
        ) -> busbar_kernel::persistence::recovery_api::StoreCall<'a> {
            Box::pin(async move {
                self.0.lock().unwrap().push("chain_break".to_string());
                Ok(())
            })
        }
    }

    struct NeverDispatched;
    #[async_trait::async_trait]
    impl AdminDispatch for NeverDispatched {
        async fn execute(&self, verb: KernelVerb, _request: &AdminRequest) -> AdminAnswer {
            panic!("a recovery verb reached the governance seam: {verb:?}");
        }
    }

    fn revoked(
        _context: &busbar_kernel::auth::effect::Context,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        busbar_kernel::config::transaction::EffectGuard,
                        busbar_kernel::config::transaction::TxnError,
                    >,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async { Err(busbar_kernel::config::transaction::TxnError::Forbidden) })
    }

    let admin = crate::root::kernel::new_kernel().admin_verb_token();

    for (path, body) in [("/api/v1/admin/chain-break", "{}")] {
        let store = Arc::new(RecordingStore::default());
        let mut binding = AdminBinding::new(Arc::new(NeverDispatched), operator_door());
        let admission: EffectAdmission = Arc::new(revoked);
        binding.effect_admission = Some(admission);
        let mut request = a_request();
        request.edit_for_test(|draft| draft.method = "POST".to_string());
        request.edit_for_test(|draft| draft.path = path.to_string());
        request.edit_for_test(|draft| draft.body = body.as_bytes().to_vec());
        let mut walk = AdminWalk::new(request);
        decode(&mut walk).unwrap_or_else(|_| panic!("{path} is a row the plane's table declares"));
        walk.granted = Some(VerbScope::Full);
        walk.effect_context = Some(busbar_kernel::auth::effect::Context::new(
            "POST",
            path,
            Default::default(),
            &busbar_kernel::auth::AdminDoor::Identified(
                busbar_contract::auth::Principal::from_id(
                    busbar_kernel::config::operator_principal_id(),
                ),
                busbar_contract::authz::Grants::of(busbar_contract::authz::Scope::Full),
            ),
        ));

        let outcome = route(
            &binding,
            Some(Arc::clone(&store)
                as Arc<
                    dyn busbar_kernel::persistence::recovery_api::Store + Send + Sync,
                >),
            &admin,
            &mut walk,
        )
        .await;

        assert!(
            store.0.lock().unwrap().is_empty(),
            "{path} reached the store without current authority"
        );
        assert_eq!(outcome, Ok(()), "{path}: the refusal is the answer");
        assert_eq!(
            walk.answer.as_ref().map(|answer| answer.status),
            Some(403),
            "{path} is refused as forbidden"
        );
    }
}

/// PT2 CHAIN-REOPEN-IDEMPOTENCY (2A-sec ruling 25 Nov 02:30): chain-break is replayed by the
/// root's one replay wrapper, as the trust decisions are. A retry under the same `Idempotency-Key`
/// and the same bytes is answered the first answer, marked replayed, and breaks the chain no second
/// time; other bytes under that key are refused `idempotency_mismatch` and reach no store.
#[tokio::test]
async fn a_replayed_chain_break_key_breaks_the_chain_once_and_answers_the_first_answer() {
    #[derive(Debug, Default)]
    struct CountingStore(std::sync::atomic::AtomicUsize);

    impl busbar_kernel::persistence::recovery_api::Store for CountingStore {
        fn chain_break<'a>(
            &'a self,
            _admin: &'a busbar_contract::caps::Grant<busbar_contract::caps::AdminVerb>,
        ) -> busbar_kernel::persistence::recovery_api::StoreCall<'a> {
            Box::pin(async move {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }
    }

    struct NeverDispatched;
    #[async_trait::async_trait]
    impl AdminDispatch for NeverDispatched {
        async fn execute(&self, verb: KernelVerb, _request: &AdminRequest) -> AdminAnswer {
            panic!("a recovery verb reached the governance seam: {verb:?}");
        }
    }

    let admin = crate::root::kernel::new_kernel().admin_verb_token();
    let store = Arc::new(CountingStore::default());
    let binding = AdminBinding::new(Arc::new(NeverDispatched), operator_door());
    let ask = async |key: &str, body: &str| {
        let mut request = a_request();
        request.edit_for_test(|draft| {
            draft.method = "POST".to_string();
            draft.path = "/api/v1/admin/chain-break".to_string();
            draft.headers = vec![("idempotency-key".to_string(), key.to_string())];
            draft.body = body.as_bytes().to_vec();
        });
        let mut walk = AdminWalk::new(request);
        decode(&mut walk).expect("chain-break is a row the plane's table declares");
        walk.granted = Some(VerbScope::Full);
        let outcome = route(
            &binding,
            Some(Arc::clone(&store)
                as Arc<
                    dyn busbar_kernel::persistence::recovery_api::Store + Send + Sync,
                >),
            &admin,
            &mut walk,
        )
        .await;
        assert_eq!(outcome, Ok(()), "chain-break under {key} answers");
        walk.answer.expect("the route answered")
    };
    let breaks = || store.0.load(std::sync::atomic::Ordering::SeqCst);

    let first = ask("break-once", "{}").await;
    assert_eq!(first.status, 204, "the first call breaks the chain");
    assert_eq!(breaks(), 1, "the first call reaches the store once");

    let again = ask("break-once", "{}").await;
    assert_eq!(again.status, first.status, "a retry: the first status");
    assert_eq!(again.body, first.body, "a retry: the first body's bytes");
    let mut marked = first.headers.clone();
    marked.push((bound::REPLAYED_HEADER.to_string(), "true".to_string()));
    assert_eq!(again.headers, marked, "a retry is marked as replayed");
    assert_eq!(breaks(), 1, "a retry breaks the chain no second time");

    let other = ask("break-once", r#"{"another":"body"}"#).await;
    assert_eq!(
        other.status,
        409,
        "{}",
        String::from_utf8_lossy(&other.body)
    );
    assert!(
        String::from_utf8_lossy(&other.body).contains("idempotency_mismatch"),
        "{}",
        String::from_utf8_lossy(&other.body)
    );
    assert_eq!(breaks(), 1, "other bytes under a used key reach no store");

    let fresh = ask("break-twice", "{}").await;
    assert_eq!(fresh.status, 204, "a new key is a new break");
    assert_eq!(breaks(), 2, "a new key breaks the chain again");
}

#[test]
fn exactly_one_verb_lands_on_the_store() {
    let landing: Vec<KernelVerb> = NEW_VERBS
        .iter()
        .copied()
        .filter(|verb| recovery_verb(*verb).is_some())
        .collect();
    assert_eq!(landing, vec![KernelVerb::ChainBreak]);
    for verb in LEGACY_VERBS
        .iter()
        .map(|row| row.verb)
        .chain(LEDGER_VERBS.iter().chain(NAMED_SURFACES.iter()).copied())
    {
        assert!(
            recovery_verb(verb).is_none(),
            "{verb:?} is not a recovery verb"
        );
    }
}

#[test]
fn an_unresolved_unit_is_sealed_by_the_method_it_asked_with() {
    let refused = &Outcome::Refused(
        busbar_contract::caps::StepName::Decode,
        ReasonCode::DecodeFailed,
    );
    let read = busbar_contract::ids::OpClassId::new(OP_UNRESOLVED_READ);
    let write = busbar_contract::ids::OpClassId::new(OP_UNRESOLVED_WRITE);

    for method in ["GET", "HEAD", "head"] {
        assert_eq!(
            unresolved_facts(Some(method), refused).op_class,
            read,
            "{method} reads"
        );
    }
    for method in ["POST", "PUT", "PATCH", "DELETE", "delete", "WHAT"] {
        let facts = unresolved_facts(Some(method), refused);
        assert_ne!(facts.op_class, read, "{method} is not a read");
        assert_eq!(facts.op_class, write, "{method} seals as a write");
    }
    assert_eq!(
        unresolved_facts(None, refused).op_class,
        read,
        "a unit that presented no method attempted no mutation"
    );
    assert_eq!(
        unresolved_facts(None, refused).finish,
        busbar_contract::unit::FinishClass::Error
    );
}

#[test]
fn the_refused_door_seals_the_refusal_that_happened() {
    let mut unrouted = a_request();
    unrouted.edit_for_test(|r| {
        r.method = "DELETE".to_string();
        r.path = "/api/v1/admin/nothing-declares-this".to_string();
    });
    let walk = a_bound_unit(unrouted);
    assert!(
        walk.verb.is_none(),
        "the fixture must be a unit whose verb never resolved"
    );

    let facts = audit(
        &walk,
        &Outcome::Refused(
            busbar_contract::caps::StepName::Authenticate,
            ReasonCode::Unauthenticated,
        ),
    );
    assert_eq!(
        facts.op_class,
        busbar_contract::ids::OpClassId::new(OP_UNRESOLVED_WRITE),
        "the DELETE it asked with, not the read it used to be sealed as"
    );
    assert_eq!(facts.finish, busbar_contract::unit::FinishClass::Error);
}

const A_DAY: u64 = 1_767_225_600;

struct SeededLedger;

#[async_trait::async_trait]
impl LedgerView for SeededLedger {
    async fn priced(&self) -> Result<crate::root::units_admin::PricedLedger, String> {
        use crate::root::units_admin::{LedgerRow, PricedLedger, RefusedRow};
        Ok(PricedLedger {
            rows: vec![
                LedgerRow {
                    bucket: "key-1".to_string(),
                    day: A_DAY,
                    priced_nanos: 7_000_000,
                    fee_count: 2,
                },
                LedgerRow {
                    bucket: "key-2".to_string(),
                    day: A_DAY,
                    priced_nanos: 1_000_000,
                    fee_count: 1,
                },
            ],
            refused: vec![RefusedRow {
                bucket: "key-3".to_string(),
                day: A_DAY,
                refusal: "ClassUnpriced(cache_read)".to_string(),
            }],
        })
    }
}

const LEDGER_PATHS: &[&str] = &[
    "/api/v1/admin/ledger/totals",
    "/api/v1/admin/ledger/checkpoints",
    "/api/v1/admin/ledger/reconciliation",
    "/api/v1/admin/ledger/migration",
];

fn a_ledger_request(path: &str) -> AdminRequest {
    AdminRequest::test_fixture(crate::root::units_admin::TestAdminRequest {
        method: "GET".to_string(),
        path: path.to_string(),
        credential: Some("admin-token".to_string()),
        headers: vec![("accept".to_string(), "application/json".to_string())],
        body: Vec::new(),
        at: 1_700_000_000,
        unit: a_fresh_unit(),
    })
}

async fn answer_over_seeded_ledger(request: AdminRequest) -> AdminAnswer {
    let mut units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        operator_door(),
    )
    .await;
    units.admin = AdminBinding::new(Arc::new(AnsweringDispatch), operator_door())
        .with_ledger_view(Arc::new(SeededLedger));
    AdminNode::new(crate::root::kernel::new_kernel(), units)
        .answer(request)
        .await
}

fn one_lane_rates() -> std::collections::BTreeMap<String, busbar_kernel::config::RateEntryCfg> {
    crate::dist_root_install::install();
    let mut entry = busbar_kernel::config::RateEntryCfg::of([
        (busbar_contract::test_units::UNIT_INPUT, 2500),
        (busbar_contract::test_units::UNIT_OUTPUT, 0),
        (busbar_contract::test_units::UNIT_CACHE_READ, 0),
        (busbar_contract::test_units::UNIT_CACHE_WRITE, 2500),
    ]);
    let plane = busbar_kernel::plane_driver::registry::plane_decl_for(
        busbar_kernel::plane_driver::dispatch::fallback_key(),
    )
    .expect("the actual fallback plane declares its billable classes");
    let zero = json::from_value(&json::json!(0)).expect("an exact free unit rate");
    for class in plane.billable_classes {
        if !busbar_contract::test_units::RESERVED_UNITS.contains(&class.class)
            && !plane.fee_units.contains(&class.class)
        {
            entry.units.insert(class.class.to_owned(), zero);
        }
    }
    std::collections::BTreeMap::from([("m".to_string(), entry)])
}

/// [`one_lane_rates`] as the llm plane's block writes it (ROOT-TERM-CUT): every class under `units:`
/// at the identical figure.
fn one_lane_plane_card() -> json::Value {
    let rates = one_lane_rates();
    let units = rates["m"].units.clone();
    json::json!({"m": {"units": units}})
}

async fn application_over_counts(
    gov: Arc<busbar_kernel::governance::GovState>,
) -> Arc<busbar_kernel::state::AppHandle> {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual Store library reads");
    let directory = crate::root::test_plugins::scratch(&format!(
        "admin-unit-{}",
        busbar_kernel::door::op_id().counter(),
    ));
    let archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let protocols: json::Value =
        json::parse_value(include_str!("../../tests/fixtures/plane_node_dialects.json").as_bytes())
            .expect("the actual model dialects are recorded");
    let protocol = protocols["body_model"]
        .as_object()
        .and_then(|rows| rows.iter().next().map(|(key, _)| key))
        .expect("the distribution links a model dialect");
    let providers = busbar_kernel::config::providers::catalog_from_str(
        &format!("wire:\n  protocol: {protocol}\n  base_url: http://127.0.0.1:9\n"),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual wire provider has its catalog declaration");
    let operator = crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(&json::json!({
        "providers": {"wire": {"protocol": protocol, "base_url": "http://127.0.0.1:9", "api_key": "none"}},
        // ROOT-TERM-CUT: the model and its card are the llm plane's own, in its block (term `pools`).
        "pools": {"models": {"m": {"provider": "wire"}}, "rate_card": one_lane_plane_card()},
        "auth": {"chain": [], "admin_auth": [operator]},
            "identity-providers": {operator: {"module": operator, "settings": {"sha256": busbar_kernel::test_hooks::operator::SETTINGS_SHA256}}},
        "store": {"module": module, "settings": settings},
        "advanced": {},
    }), &crate::root::boot::axis_test_grammar())
    .expect("the real admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &providers)
        .expect("the real admin deployment resolves");
    let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
        as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (mut built, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        crate::root::test_plugins::trusted_config(&directory),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the product builds the actual admin application");
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        limits.stage_boot();
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                built
                    .governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured Store exposes canonical persistence"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("the canonical rate history binds");
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the actual configured Store boots its initial rate history");
    }
    limits
        .keep()
        .await
        .expect("the real application limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    built.governance = Some(gov);
    Arc::new(busbar_kernel::state::AppHandle::new(Arc::new(built)))
}

async fn answer_over_counts(
    handle: Arc<busbar_kernel::state::AppHandle>,
    path: &str,
) -> json::Value {
    let mut units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        operator_door(),
    )
    .await;
    units.admin = AdminBinding::new(Arc::new(AnsweringDispatch), operator_door()).with_ledger_view(
        Arc::new(crate::root::units_admin::CountsLedger::new(handle)),
    );
    let answer = AdminNode::new(crate::root::kernel::new_kernel(), units)
        .answer(a_ledger_request(path))
        .await;
    assert_eq!(answer.status, 200, "{path} did not answer");
    json::parse_value(&answer.body).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[tokio::test]
async fn the_ledger_paths_answer_counts_times_card_and_survive_a_restart() {
    use busbar_kernel::governance::{GovState, VirtualKey};
    let core = crate::root::real_store::core().await;
    let key = VirtualKey {
        id: "vk_one_ledger".to_string(),
        generation_hash: "h:vk_one_ledger".to_string(),
        name: "one-ledger".to_string(),
        enabled: true,
        revision: 1,
        ..Default::default()
    };
    core.identity()
        .put_key(&key)
        .await
        .expect("the key persists");
    let gov = Arc::new(
        GovState::new_with_core(Arc::clone(&core), None, None)
            .await
            .expect("governance builds"),
    );
    // Boot the deployment's plane card before usage captures its price era. Both accrual and
    // the views use that configured cost model, just as the serving application does.
    let application = application_over_counts(Arc::clone(&gov)).await;
    let app = application.load();
    let lane = format!(
        "{}{}m",
        busbar_kernel::plane_driver::dispatch::fallback_key(),
        busbar_kernel::cost::PLANE_LANE_SEP,
    );
    let now = busbar_kernel::store::now();
    let input = std::collections::BTreeMap::from([(
        busbar_contract::test_units::UNIT_INPUT.to_string(),
        1_000u64,
    )]);
    // THE COLD COMMIT (FX-SWEEP; was `flush_budgets`, a no-op since the switch, deleted by FX-B8):
    // the usage's tail is committed by a fresh node's real money writer, and the row is read
    // through the one reader (the shared row has no writer since the switch).
    let mut node = crate::cold_commit::ColdNode::open(&core, 1).await;
    gov.record_usage(&app.cost, &key, "", &lane, &input, now);
    assert!(node.commit().await > 0, "the usage left in a money tail");

    let stored = busbar_kernel::governance::batch::bucket_totals(&core, &key.id, 0)
        .await
        .expect("the row reads")
        .plain;
    assert_eq!(
        stored.lanes.len(),
        1,
        "the store holds the one model's counts"
    );
    let stored_lane = &stored.lanes[0];
    assert_eq!(
        stored_lane.lane, lane,
        "the row is keyed by the plane-qualified lane it was recorded on"
    );
    assert_eq!(
        stored_lane.scale,
        busbar_contract::count::COUNT_SCALE,
        "the persisted envelope declares micro-units"
    );
    let expected_counts: std::collections::BTreeMap<_, _> = input
        .iter()
        .map(|(unit, quantity)| (unit.clone(), busbar_contract::count::Count::from(*quantity)))
        .collect();
    assert_eq!(
        stored_lane
            .counts()
            .expect("the stored scale decodes exactly"),
        expected_counts,
        "the stored envelope retains the original whole-unit quantity, never spend"
    );

    let totals = answer_over_counts(Arc::clone(&application), "/api/v1/admin/ledger/totals").await;
    let rows = totals["rows"].as_array().expect("rows");
    let Some(row) = rows.iter().find(|r| r["bucket"] == "vk_one_ledger") else {
        // Which half of the view dropped it: the key listing, or a total priced to nothing.
        let listed = gov.all_keys_async().await.map(|keys| keys.len());
        let bucket = gov
            .priced_bucket_async(
                &app.cost,
                &key.id,
                busbar_kernel::governance::WINDOW_TOTAL,
                busbar_kernel::store::now(),
            )
            .await
            .map(|bucket| (bucket.spend, bucket.billable_requests));
        // Preserve the history state alongside the counts if pricing refuses to serve the row.
        let dated = busbar_kernel::rate_apply::dated_history().is_some();
        panic!(
            "the key's row is served: {totals}; keys listed: {listed:?}; the key's total \
             (spend, billable requests): {bucket:?}; a dated rate history is booted: {dated}"
        );
    };
    assert_eq!(row["priced_micros"], "2500", "1,000 tokens x 2.5: {totals}");
    assert_eq!(row["priced_nanos"], "2500000");
    assert_eq!(
        answer_over_counts(
            Arc::clone(&application),
            "/api/v1/admin/ledger/reconciliation"
        )
        .await["holds"],
        true
    );

    let restarted = Arc::new(
        GovState::new_with_core(Arc::clone(&core), None, None)
            .await
            .expect("governance builds"),
    );
    restarted
        .hydrate_node_budgets(&app.cost, 9_001, now)
        .await
        .expect("the boot hydrates");
    assert_eq!(
        answer_over_counts(
            application_over_counts(restarted).await,
            "/api/v1/admin/ledger/totals",
        )
        .await,
        totals,
        "a restart serves the same money from the same counts"
    );
}

#[tokio::test]
async fn every_ledger_view_answers_from_the_ledger_and_not_from_the_dispatch() {
    let mut bodies = Vec::new();
    for path in LEDGER_PATHS {
        let answer = answer_over_seeded_ledger(a_ledger_request(path)).await;
        assert_eq!(answer.status, 200, "{path} did not answer");
        assert_eq!(
            answer.headers,
            vec![("content-type".to_string(), "application/json".to_string())],
            "{path} carried a header the view does not set"
        );
        let parsed: json::Value =
            json::parse_value(&answer.body).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert!(parsed.is_object(), "{path} did not answer a JSON object");
        assert_ne!(
            answer.body, br#"{"entries":[]}"#,
            "{path} fell through to the dispatch"
        );
        bodies.push(answer.body);
    }
    let mut distinct = bodies.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(
        distinct.len(),
        LEDGER_PATHS.len(),
        "two views answered the same bytes"
    );
}

#[tokio::test]
async fn each_view_serves_the_figures_the_ledger_holds() {
    let body = async |path: &str| -> json::Value {
        json::parse_value(&answer_over_seeded_ledger(a_ledger_request(path)).await.body)
            .expect("valid JSON")
    };

    let totals = body("/api/v1/admin/ledger/totals").await;
    let rows = totals["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["bucket"], "key-1");
    assert_eq!(rows[0]["day"], A_DAY);
    assert_eq!(rows[0]["lane"], "");
    assert_eq!(rows[0]["provider"], "");

    assert_eq!(rows[0]["priced_nanos"], "7000000");
    assert_eq!(rows[0]["priced_micros"], "7000");
    assert_eq!(rows[0]["fee_count"], 2);
    let refused = totals["refused"].as_array().expect("refused");
    assert_eq!(refused.len(), 1, "the refused row is named, never served");
    assert_eq!(refused[0]["bucket"], "key-3");
    assert_eq!(refused[0]["refusal"], "ClassUnpriced(cache_read)");

    assert_eq!(
        body("/api/v1/admin/ledger/checkpoints").await,
        json::json!({"checkpoints": []})
    );
    assert_eq!(
        body("/api/v1/admin/ledger/migration").await,
        json::json!({"migrated": false, "marker": null})
    );
}

async fn real_admin_dispatch() -> RealAdmin {
    use crate::distribution::rig::native_admin;
    crate::dist_root_install::install();
    busbar_core_admin::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual Store library reads");
    let directory = crate::root::test_plugins::scratch(&format!(
        "admin-unit-{}",
        busbar_kernel::door::op_id().counter(),
    ));
    let archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the signing key");
    let signing_key = signing_key
        .to_str()
        .expect("the scratch path is UTF-8")
        .to_owned();
    // The start stage over the staged plugins, as `main` runs it, binds the linked operator; its
    // settings are the SHA-256 digest of the fixture admin token (governance holds none, MR-D).
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let operator = native_admin::bind_operator(&plugins);
    let document = json::json!({
        "providers": {},
        "identity-providers": {
            (operator): {
                "module": operator,
                "settings": {"sha256": crate::root::test_plugins::sha256(b"admin-token")},
            },
        },
        "auth": {"chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key}},
        "store": {"module": module, "settings": settings},
        "advanced": {},
    });
    // Served in the production boot order: the serving candidate opens the auth owners and
    // installs the native admin authority over them (`prepare_native_candidate`). An App only
    // built (`build_app`) has no opened operator position, and its door answers 401.
    let served = native_admin::serve(native_admin::AdminServing::new(document, plugins)).await;
    let handle = Arc::clone(served.handle());
    // The inner router is the admin router `main` builds over the very handle the native admin
    // door judges through (its document states no limits: the configured defaults). A router
    // from `build_router` wraps the App in a handle of its own, whose admin chain holds no native
    // authority for this request's execution, and answers 401.
    let inner = busbar_kernel::router::build_admin_router_on_with_dispatch_layer(
        &handle,
        busbar_kernel::config::DEFAULT_REQUEST_BODY_MAX_BYTES,
        busbar_kernel::config::DEFAULT_RESPONSE_HEADERS_SERVER_TIMING,
        crate::root::units_admin::live::admin_dispatch_layer,
    );
    RealAdmin {
        dispatch: RouterDispatch::new(
            inner,
            &tokio::runtime::Handle::current(),
            Arc::clone(served.replays()),
        ),
        handle,
        _served: served,
    }
}

/// The product's admin application as the operator listener serves it: its inner router behind
/// a [`RouterDispatch`], and the handle its native admin authority judges each request through.
/// The application installs native admin, so a request reaches the router only as the listener
/// hands it over (bound to its invocation, with its physical owner) and admitted by the live door.
struct RealAdmin {
    dispatch: RouterDispatch,
    handle: Arc<busbar_kernel::state::AppHandle>,
    /// The served deployment (its Store, node, generation workers and listeners), kept alive for
    /// as long as the test drives its application.
    _served: crate::distribution::rig::native_admin::ServedAdmin,
}

/// One request the operator listener accepted: the bound unit the node answers, the physical
/// owner the node completes, and the connection, stream and admission budget that own it, kept
/// until the answer is taken.
struct NativeAdminRequest {
    request: AdminRequest,
    pending: busbar_kernel::inbound::native::CompletingPhysicalRequest,
    stream: busbar_kernel::inbound::native::StreamOwner,
    connection: busbar_kernel::inbound::native::PhysicalConnection,
    budget: Arc<busbar_kernel::limits::process_admission::ProcessAdmission>,
}

impl RealAdmin {
    /// The production admin door over this application's handle.
    fn door(&self) -> AdminDoorFn {
        super::bound::live_admin_door(Arc::clone(&self.handle))
    }

    /// `GET /api/v1/admin/audit` presenting the operator's credential, accepted on an operator
    /// listener over this application exactly as a served connection hands it to the node.
    fn authenticated_request(&self) -> NativeAdminRequest {
        use busbar_contract::route::{RouteAuth, METHOD_GET, PATH_EXACT};
        use busbar_kernel::guest::{Claimant, GuestList, Line, LineAuth, Route};
        use busbar_kernel::inbound::native::{
            AcceptedConnection, PhysicalListener, PhysicalPlan, RouteBinding,
        };
        use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
        const PATH: &str = "/api/v1/admin/audit";
        let app = self.handle.load();
        let transport = crate::root::min3_boot::transports::tests::framer(&["http"]);
        let line = Line {
            route: Route {
                methods: METHOD_GET,
                path_form: PATH_EXACT,
                path: PATH.into(),
                fields: Vec::new(),
                rung: 0,
            },
            claimant: Claimant::Clean("core".into()),
            auth: LineAuth::None,
            upgrade: None,
            offered: busbar_contract::route::AuthPoints::EMPTY,
        };
        let guests = GuestList::seal(vec![line.clone()]).expect("the admin route seals");
        let plan = PhysicalPlan::new(
            "operator".into(),
            transport.clone(),
            guests,
            vec![RouteBinding::core(line, RouteAuth::Admin).expect("the admin route binds")],
        )
        .expect("the operator listener plan");
        let prepared = Arc::new(
            busbar_kernel::router::PreparedListener::new(
                &app,
                &busbar_kernel::plugin_routes::PluginRouteTable::empty(),
                Vec::new(),
                Vec::new(),
                None,
                false,
            )
            .expect("the operator listener prepares")
            .with_physical(plan)
            .expect("the operator listener takes its physical plan"),
        );
        let listener = PhysicalListener::new(
            Arc::clone(&self.handle),
            "operator".into(),
            transport,
            AdmissionClass::Operator,
            Arc::new(move |_, slot| (slot == "operator").then(|| prepared.clone())),
        )
        .expect("the operator listener");
        let budget = ProcessAdmission::new(1);
        let connection = listener.connect(
            AcceptedConnection::capture(
                &budget.connection_storage(AdmissionClass::Operator),
                "192.0.2.1",
                "192.0.2.2",
                "http/1.1",
                &[],
            )
            .expect("the accepted connection"),
        );
        let lease = budget
            .try_enter(AdmissionClass::Operator)
            .expect("an operator admission");
        let credit = lease.try_reserve(0).expect("the empty body's credit");
        let body = busbar_contract::secure::SecureVec::with_capacity(credit.len())
            .expect("the empty body");
        let (request, stream) = connection
            .head(
                1,
                busbar_kernel::inbound::Head {
                    method: "GET".into(),
                    target: PATH.into(),
                    fields: vec![
                        ("authorization".to_string(), b"Bearer admin-token".to_vec()),
                        ("accept".to_string(), b"application/json".to_vec()),
                    ]
                    .into(),
                    authority: String::new(),
                    query: None,
                },
                lease,
                None,
            )
            .expect("the request head");
        let request = request
            .finish_input(body, credit)
            .expect("the request input");
        let binding = request.binding().clone();
        let pending = request
            .begin_completion()
            .expect("the request's physical owner");
        let snapshot = binding.snapshot().expect("the bound request snapshot");
        let request = AdminRequest::from_binding(
            binding,
            Some(
                busbar_kernel::inbound::http_projection::HttpProjection::from_snapshot(snapshot)
                    .expect("the request projection"),
            ),
        )
        .expect("the bound admin request");
        NativeAdminRequest {
            request,
            pending,
            stream,
            connection,
            budget,
        }
    }
}

impl NativeAdminRequest {
    async fn answered_by(self, node: &AdminNode) -> AdminAnswer {
        let NativeAdminRequest {
            request,
            pending,
            stream,
            connection,
            budget,
        } = self;
        let answer = node.answer_physical(request, pending).await;
        drop((stream, connection, budget));
        answer
    }
}

struct PanickingDispatch {
    calls: std::sync::atomic::AtomicUsize,
    next: RouterDispatch,
}

#[async_trait::async_trait]
impl AdminDispatch for PanickingDispatch {
    async fn execute(&self, verb: KernelVerb, request: &AdminRequest) -> AdminAnswer {
        self.execute_authorized(verb, request, None, None).await
    }

    async fn execute_authorized(
        &self,
        verb: KernelVerb,
        request: &AdminRequest,
        admission: Option<&busbar_kernel::inbound::RequestAdmission>,
        execution: Option<&Arc<busbar_kernel::auth::native_admin::ExecutionAdmission>>,
    ) -> AdminAnswer {
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            panic!("the operation's body panicked");
        }
        self.next
            .execute_authorized(verb, request, admission, execution)
            .await
    }
}

#[tokio::test]
async fn a_panicking_step_leaves_the_node_serving_valid_operations() {
    let real = real_admin_dispatch().await;
    let door = real.door();
    let (first_request, second_request) =
        (real.authenticated_request(), real.authenticated_request());
    let dispatch = Arc::new(PanickingDispatch {
        calls: std::sync::atomic::AtomicUsize::new(0),
        next: real.dispatch,
    });
    let units = crate::root::kernel::ProductionUnits::admin_only(dispatch.clone(), door).await;
    let node = AdminNode::new(crate::root::kernel::new_kernel(), units);
    let node = Arc::new(node);
    let first = Arc::clone(&node);
    let ended = tokio::spawn(async move { first_request.answered_by(&first).await }).await;
    assert!(ended
        .expect_err("the fixture's first dispatch panics")
        .is_panic());
    let answer = second_request.answered_by(&node).await;
    assert_eq!(answer.status, 200);
    let document: json::Value = json::parse_value(&answer.body).expect("audit JSON");
    assert!(
        document["items"].is_array(),
        "a real valid operation answered after the panic"
    );
    assert_eq!(dispatch.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_unopened_ledger_answers_empty_rather_than_absent() {
    let units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        operator_door(),
    )
    .await;
    let node = AdminNode::new(crate::root::kernel::new_kernel(), units);
    let body = async |path: &str| -> json::Value {
        let answer = node.answer(a_ledger_request(path)).await;
        assert_eq!(answer.status, 200, "{path}");
        json::parse_value(&answer.body).expect("valid JSON")
    };
    assert_eq!(
        body("/api/v1/admin/ledger/totals").await["rows"],
        json::json!([])
    );
    assert_eq!(
        body("/api/v1/admin/ledger/checkpoints").await["checkpoints"],
        json::json!([])
    );
    assert_eq!(
        body("/api/v1/admin/ledger/migration").await["migrated"],
        false
    );
    assert_eq!(
        body("/api/v1/admin/ledger/migration").await["marker"],
        json::Value::new()
    );

    assert_eq!(
        body("/api/v1/admin/ledger/reconciliation").await["holds"],
        true
    );
}

#[tokio::test]
async fn the_reconciliation_holds_unless_a_row_is_refused_and_names_it() {
    let served: json::Value = json::parse_value(
        &answer_over_seeded_ledger(a_ledger_request("/api/v1/admin/ledger/reconciliation"))
            .await
            .body,
    )
    .expect("valid JSON");
    assert_eq!(
        served["holds"], false,
        "a refused row is a row not measured"
    );
    assert_eq!(served["discrepancies"], json::json!([]));
    let refused = served["refused"].as_array().expect("refused");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["bucket"], "key-3");
}

#[tokio::test]
async fn verify_names_a_refused_row_and_every_other_finding() {
    let fixture = crate::root::durability::tests::NativeFixture::new(7).await;
    let node_book = crate::root::durability::node_book(
        fixture.journal.clone(),
        crate::root::durability::tests::BUDGET,
    )
    .await
    .unwrap();
    node_book
        .durability
        .lock()
        .expect("unpoisoned")
        .restart_findings
        .push("the journal does not verify: a forged record".to_string());
    let audit =
        crate::root::units_admin::NodeAudit::new(std::sync::Arc::clone(&node_book.durability));
    let answer = crate::root::units_admin::bound::verify_effect(&SeededLedger, Some(&audit), None)
        .await
        .expect("a refused row must not take /admin/verify down");
    let body: json::Value = json::parse_value(&answer.body).expect("valid JSON");
    let findings: Vec<&str> = body["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(json::Value::as_str)
        .collect();
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("restart: ") && f.contains("a forged record")),
        "the independent finding must still be reported: {body}"
    );
    assert!(
        findings.iter().any(|f| f.starts_with("refused counts: ")
            && f.contains("key-3")
            && f.contains(&A_DAY.to_string())
            && f.contains("ClassUnpriced(cache_read)")),
        "the refused row must be a named finding: {body}"
    );
    assert_eq!(body["identity_holds"], false, "{body}");
    assert_eq!(body["ok"], false, "{body}");
}

#[tokio::test]
async fn a_ledger_view_answers_an_unauthenticated_caller_exactly_as_the_legacy_usage_read_does() {
    let under = async |path: &str, credential: Option<&str>, revoked: bool| -> AdminAnswer {
        let mut request = a_ledger_request(path);
        request.edit_for_test(|draft| draft.credential = credential.map(ToString::to_string));

        let door = if revoked {
            a_door_that_identifies_the_operator()
        } else {
            operator_door()
        };
        let units =
            crate::root::kernel::ProductionUnits::admin_only(Arc::new(AnsweringDispatch), door)
                .await
                .with_auth_bindings(crate::root::auth_bindings::AuthBindings::new(Arc::new(
                    Denylist(revoked),
                )));
        AdminNode::new(crate::root::kernel::new_kernel(), units)
            .answer(request)
            .await
    };

    let refused = under("/api/v1/admin/usage", Some("admin-token"), true).await;
    assert_ne!(
        refused.status, 200,
        "the control must actually be a refusal, or this test compares two successes"
    );
    for path in LEDGER_PATHS {
        assert_eq!(
            blind_to_request_id(under(path, Some("admin-token"), true).await),
            blind_to_request_id(refused.clone()),
            "{path} does not refuse a revoked credential the way /usage does"
        );
    }

    let admitted = under("/api/v1/admin/usage", None, false).await;
    assert_eq!(admitted.status, 200, "the open chain admits the control");
    for path in LEDGER_PATHS {
        assert_eq!(
            under(path, None, false).await.status,
            admitted.status,
            "{path} does not admit a credential-less caller the way /usage does"
        );
    }
}

#[test]
fn a_read_only_credential_reaches_every_view_and_still_no_mutation() {
    let decide = |path: &str, method: &str, granted: VerbScope| -> bool {
        let mut request = a_ledger_request(path);
        request.edit_for_test(|draft| draft.method = method.to_string());
        let mut walk = AdminWalk::new(request);
        walk.granted = Some(granted);
        approve(&walk).is_ok()
    };

    for path in LEDGER_PATHS {
        assert!(
            decide(path, "GET", VerbScope::ReadOnly),
            "{path} refused a read-only credential"
        );
        assert!(
            decide(path, "GET", VerbScope::Full),
            "{path} refused a full credential"
        );
    }
    assert!(
        !decide("/api/v1/admin/config/settings", "PUT", VerbScope::ReadOnly),
        "the scope gate is not checking anything: a read-only credential reached a mutation"
    );
}

#[test]
fn a_ledger_view_is_read_only_in_every_table_that_has_an_opinion() {
    for path in LEDGER_PATHS {
        let row = busbar_core_admin::admin_codec::verbs::resolve("GET", path)
            .unwrap_or_else(|| panic!("{path} is not in the plane's table"));
        assert!(
            row.read_only,
            "{path} is not read-only in the plane's table"
        );
        assert_eq!(
            row.op_class(),
            busbar_contract::ids::OpClassId::new("admin_read")
        );

        let verb = kernel_verb(&row).unwrap_or_else(|| panic!("{path} names no kernel verb"));
        assert!(LEDGER_VERBS.contains(&verb), "{path} is not a ledger verb");
        assert_eq!(
            busbar_core_admin::verbs::required_scope(verb),
            busbar_core_admin::verbs::required_scope(KernelVerb::GetUsage),
            "{path} does not require what the legacy /usage read requires"
        );
        assert_eq!(
            busbar_kernel::admin::scope::admin_required_scope("GET", path),
            Scope::ReadOnly
        );
    }
}

#[tokio::test]
async fn a_view_never_reaches_the_dispatch_and_answers_a_read_only_grant() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingDispatch(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl AdminDispatch for CountingDispatch {
        async fn execute(&self, _verb: KernelVerb, _request: &AdminRequest) -> AdminAnswer {
            self.0.fetch_add(1, Ordering::Relaxed);

            AdminAnswer {
                status: 599,
                headers: Vec::new(),
                body: b"the dispatch was reached".to_vec(),
            }
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let admin = crate::root::kernel::new_kernel().admin_verb_token();

    // The rate-history read answers from the stored card history, not from the ledger view this
    // test seeds; its own tests are `busbar-core-admin`'s `rate_history_tests`.
    for verb in LEDGER_VERBS
        .iter()
        .filter(|verb| **verb != KernelVerb::GetLedgerRateHistory)
    {
        let verbs = busbar_core_admin::verbs::Verbs::new(
            CoreGovernance::new(
                Arc::new(CountingDispatch(Arc::clone(&calls))),
                Arc::new(SeededLedger),
                None,
                *verb,
                a_ledger_request("/api/v1/admin/ledger/totals"),
            ),
            None::<Arc<dyn busbar_kernel::persistence::recovery_api::Store + Send + Sync>>,
            Arc::new(busbar_kernel::ratelimit::MutationLimiter::new()),
        );
        let answer = verbs
            .execute(
                *verb,
                &admin,
                "admin",
                VerbScope::ReadOnly,
                1_700_000_000,
                b"",
            )
            .await
            .unwrap_or_else(|r| panic!("{verb:?} was refused: {r:?}"));
        assert_eq!(answer.status, 200);
    }
    assert_eq!(
        calls.load(Ordering::Relaxed),
        0,
        "a ledger view reached the dispatch, which has no handler for it"
    );

    let verbs = busbar_core_admin::verbs::Verbs::new(
        CoreGovernance::new(
            Arc::new(CountingDispatch(Arc::clone(&calls))),
            Arc::new(SeededLedger),
            None,
            KernelVerb::AmendRateHistory,
            a_ledger_request("/api/v1/admin/ledger/amend-rate-history"),
        ),
        None::<Arc<dyn busbar_kernel::persistence::recovery_api::Store + Send + Sync>>,
        Arc::new(busbar_kernel::ratelimit::MutationLimiter::new()),
    );
    assert!(verbs
        .execute(
            KernelVerb::AmendRateHistory,
            &admin,
            "admin",
            VerbScope::ReadOnly,
            1_700_000_000,
            b"",
        )
        .await
        .is_err());
}

const AUDIT_PATHS: &[&str] = &[
    "/api/v1/admin/audit/head",
    "/api/v1/admin/audit/range",
    "/api/v1/admin/audit/keys",
];

struct SealedChain {
    chain: busbar_kernel_audit::AuditChain,
    records: Vec<busbar_kernel_audit::AuditRecord>,
    keys: busbar_kernel_audit::AuditKeySet,
}

#[async_trait::async_trait]
impl AuditView for SealedChain {
    fn read(
        &self,
        take: &mut dyn FnMut(
            &busbar_kernel_audit::AuditChain,
            Option<&[busbar_kernel_audit::AuditRecord]>,
        ),
    ) {
        take(&self.chain, Some(&self.records));
    }

    fn keys(&self) -> busbar_kernel_audit::AuditKeySet {
        self.keys.clone()
    }
}

fn an_audit_pass() -> busbar_contract::caps::Pass<busbar_contract::caps::Audit> {
    busbar_kernel::teller::verb_audit_pass(&crate::root::kernel::new_kernel())
}

fn a_sealed_chain() -> SealedChain {
    use busbar_contract::caps::{OriginKind, Outcome as UnitOutcome, UnitKey};
    use busbar_kernel_audit::{
        Audit as _, AuditInputs, Controls, FinishClass, OpClassId, OutcomeFacts, Subject, Usage,
        What,
    };

    let signer = busbar_kernel_audit::AuditSigningKey::from_seed(&[7u8; 32]);
    let mut keys = busbar_kernel_audit::AuditKeySet::new();
    keys.insert(
        busbar_kernel_audit::AuditVerifyingKey::from_hex(&signer.public_key_hex())
            .expect("a public key"),
    );
    let mut chain = busbar_kernel_audit::AuditChain::new().signing_with(signer);

    let token = an_audit_pass();
    let mut records = Vec::new();
    for unit in 1..=3u64 {
        records.push(chain.seal(
            AuditInputs {
                subject: Subject::principal(&format!("pseudonym-{unit}")),
                what: What {
                    unit_key: UnitKey::new(unit),
                    incarnation: 0,
                    op_class: OpClassId::new("chat.completion"),
                    destination: Some("upstream-a".into()),
                    parent: None,
                    pre_hook_head: None,
                    post_hook_head: None,
                },
                wall: 1_700_000_000 + unit,
                mono: unit * 1_000,
                origin: crate::root::kernel::new_kernel().origin(OriginKind::Client),
                outcome: OutcomeFacts {
                    unit_end: UnitOutcome::Completed,
                    step: None,
                    finish: FinishClass::Complete,
                    hook_failed: false,
                    emission_delta: 0,
                    stale_policy: false,
                },
                usage: Usage {
                    lines: Vec::new(),
                    tier_bp: 9_000,
                    fee_count: 1,
                    rate_card_version: Some([3; 20]),
                    bucket_chain_ref: "chain:free>paid".into(),
                },
                controls: Controls {
                    lease_epoch: 4,
                    policy_epoch: 7,
                    ..Controls::default()
                },
                correlation_label: None,
                unit: busbar_kernel_audit::UnitFacts::default(),
            },
            &token,
        ));
    }
    SealedChain {
        chain,
        records,
        keys,
    }
}

async fn answer_over_a_sealed_chain(request: AdminRequest) -> AdminAnswer {
    let mut units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        operator_door(),
    )
    .await;
    units.admin = AdminBinding::new(Arc::new(AnsweringDispatch), operator_door())
        .with_audit_view(Arc::new(a_sealed_chain()) as Arc<dyn AuditView>);
    AdminNode::new(crate::root::kernel::new_kernel(), units)
        .answer(request)
        .await
}

#[tokio::test]
async fn audit_verifying_keys_use_the_shared_cursor_page() {
    let mut audit = a_sealed_chain();
    for seed in [11u8, 19, 23] {
        let signer = busbar_kernel_audit::AuditSigningKey::from_seed(&[seed; 32]);
        audit.keys.insert(
            busbar_kernel_audit::AuditVerifyingKey::from_hex(&signer.public_key_hex()).unwrap(),
        );
    }
    let mut expected: Vec<String> = audit
        .keys
        .keys()
        .iter()
        .map(|key| key.key_id().to_owned())
        .collect();
    expected.sort();
    let mut units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        operator_door(),
    )
    .await;
    units.admin = AdminBinding::new(Arc::new(AnsweringDispatch), operator_door())
        .with_audit_view(Arc::new(audit) as Arc<dyn AuditView>);
    let node = AdminNode::new(crate::root::kernel::new_kernel(), units);
    let mut path = "/api/v1/admin/audit/keys?limit=1".to_string();
    let mut ids = Vec::new();
    for page in 0..4 {
        let answer = node.answer(a_ledger_request(&path)).await;
        assert_eq!(answer.status, 200);
        let body: json::Value = json::parse_value(&answer.body).unwrap();
        let items = body["items"].as_array().expect("every list uses items");
        assert_eq!(items.len(), 1);
        ids.push(items[0]["key_id"].as_str().unwrap().to_string());
        assert_eq!(body["algorithm"].as_str(), Some("ed25519"));
        assert!(body.get("keys").is_none(), "one collection member only");
        if page == 3 {
            assert!(body["next_cursor"].is_null());
        } else {
            let cursor = body["next_cursor"].as_str().expect("another key remains");
            assert!(cursor.starts_with("k1."), "use the common cursor format");
            path = format!("/api/v1/admin/audit/keys?limit=1&cursor={cursor}");
        }
    }
    assert_eq!(ids, expected, "each public key appears exactly once");
    let answer = node
        .answer(a_ledger_request("/api/v1/admin/audit/keys?cursor=invalid"))
        .await;
    assert_eq!(answer.status, 400);
    assert!(String::from_utf8(answer.body)
        .unwrap()
        .contains("malformed_cursor"));
}

#[tokio::test]
async fn the_three_chain_reads_answer_with_the_chains_own_bytes() {
    let head = answer_over_a_sealed_chain(a_ledger_request("/api/v1/admin/audit/head")).await;
    assert_eq!(head.status, 200, "the head read did not answer");
    let head_body = String::from_utf8(head.body).expect("the head read answers UTF-8");
    assert!(
        head_body.contains(r#""signature_domain":"busbar.audit.record.v1""#),
        "the head read did not come from the chain: {head_body}"
    );

    assert!(
        head_body.contains(r#""next_seq":4"#),
        "the head read does not see the sealed records: {head_body}"
    );
    assert!(
        head_body.contains(r#""head":{"#) && head_body.contains(r#""seq":3"#),
        "the head read reports no tip: {head_body}"
    );

    let range =
        answer_over_a_sealed_chain(a_ledger_request("/api/v1/admin/audit/range?from=2&to=3")).await;
    assert_eq!(range.status, 200, "the range read did not answer");
    let range_body = String::from_utf8(range.body).expect("the range read answers UTF-8");
    assert!(
        range_body.contains(r#""from":2"#) && range_body.contains(r#""to":3"#),
        "the range read did not take its window from the query: {range_body}"
    );

    assert!(
        range_body.contains("pseudonym-2") && range_body.contains("pseudonym-3"),
        "the range read is missing records inside its window: {range_body}"
    );
    assert!(
        !range_body.contains("pseudonym-1"),
        "the range read returned a record outside its window: {range_body}"
    );

    let keys = answer_over_a_sealed_chain(a_ledger_request("/api/v1/admin/audit/keys")).await;
    assert_eq!(keys.status, 200, "the key read did not answer");
    let keys_body = String::from_utf8(keys.body).expect("the key read answers UTF-8");
    let signer = busbar_kernel_audit::AuditSigningKey::from_seed(&[7u8; 32]);
    assert!(
        keys_body.contains(&signer.public_key_hex()),
        "the key read does not publish the key that signed the chain: {keys_body}"
    );
    assert!(
        keys_body.contains(r#""algorithm":"ed25519""#),
        "the key read names no algorithm: {keys_body}"
    );

    assert!(
        !keys_body.contains(&"07".repeat(32)),
        "the key read published secret key material: {keys_body}"
    );
}

#[tokio::test]
async fn an_unbound_chain_refuses_rather_than_answering_an_empty_head() {
    let mut units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        operator_door(),
    )
    .await;

    units.admin = AdminBinding::new(Arc::new(AnsweringDispatch), operator_door());
    let node = AdminNode::new(crate::root::kernel::new_kernel(), units);
    for path in AUDIT_PATHS {
        let answer = node.answer(a_ledger_request(path)).await;
        assert_eq!(answer.status, 404, "{path} answered over an unbound chain");
        assert!(
            !String::from_utf8_lossy(&answer.body).contains("entries"),
            "{path} reached the legacy dispatch"
        );
    }
}

#[tokio::test]
async fn a_range_read_that_names_no_window_is_refused_rather_than_widened() {
    for target in [
        "/api/v1/admin/audit/range",
        "/api/v1/admin/audit/range?from=2",
        "/api/v1/admin/audit/range?to=3",
        "/api/v1/admin/audit/range?from=3&to=2",
        "/api/v1/admin/audit/range?from=two&to=three",
    ] {
        let answer = answer_over_a_sealed_chain(a_ledger_request(target)).await;
        assert_eq!(answer.status, 400, "{target} was not refused as malformed");
    }

    assert_eq!(
        answer_over_a_sealed_chain(a_ledger_request("/api/v1/admin/audit/range?from=1&to=3"))
            .await
            .status,
        200
    );
}

#[test]
fn a_chain_read_is_read_only_in_every_table_that_has_an_opinion() {
    for path in AUDIT_PATHS {
        let row = busbar_core_admin::admin_codec::verbs::resolve("GET", path)
            .unwrap_or_else(|| panic!("{path} is not in the plane's table"));
        assert!(
            row.read_only,
            "{path} is not read-only in the plane's table"
        );
        assert_eq!(
            row.op_class(),
            busbar_contract::ids::OpClassId::new("admin_read")
        );

        let verb = kernel_verb(&row).unwrap_or_else(|| panic!("{path} names no kernel verb"));
        assert!(AUDIT_VERBS.contains(&verb), "{path} is not an audit verb");
        assert_eq!(
            busbar_core_admin::verbs::required_scope(verb),
            busbar_core_admin::verbs::required_scope(KernelVerb::GetAudit),
            "{path} does not require what the legacy /audit read requires"
        );
        assert_eq!(
            busbar_kernel::admin::scope::admin_required_scope("GET", path),
            Scope::ReadOnly
        );
    }
}

#[test]
fn every_1_6_0_row_names_a_kernel_verb_and_no_name_is_empty() {
    for verb in NEW_VERBS
        .iter()
        .chain(LEDGER_VERBS.iter())
        .chain(AUDIT_VERBS.iter())
    {
        let name = busbar_core_admin::verb::verb_name(*verb)
            .unwrap_or_else(|| panic!("{verb:?} has no name, so no row can ever reach it"));
        assert!(!name.is_empty(), "{verb:?} names the empty string");
        let row = busbar_core_admin::admin_codec::verbs::table()
            .into_iter()
            .find(|row| row.verb == name)
            .unwrap_or_else(|| panic!("{verb:?} ({name}) has no row in the closed table"));
        assert_eq!(
            kernel_verb(&row),
            Some(*verb),
            "{name} resolves to a different verb than the one that names it"
        );
    }

    assert_eq!(
        busbar_core_admin::verb::verb_name(KernelVerb::GetAudit),
        None
    );
    assert_eq!(
        kernel_verb(
            &busbar_core_admin::admin_codec::verbs::resolve("GET", "/api/v1/admin/audit")
                .expect("the legacy audit read is in the table")
        ),
        Some(KernelVerb::GetAudit)
    );
}

#[tokio::test]
async fn the_one_document_describes_the_ledger_views() {
    // The ledger no longer has a document path of its own (#304): the one document is `GET /openapi.json`.
    crate::install_admin_openapi();
    let served = busbar_core_admin::v1::json::openapi_document();
    let document: json::Value = json::parse_value(served.as_bytes()).expect("it is JSON");
    let paths = document["paths"].as_object().expect("it declares paths");
    assert!(
        paths.contains_key(&"/api/v1/admin/usage"),
        "the one document is the administrative one"
    );

    for path in LEDGER_PATHS {
        let op = &paths
            .get(path)
            .unwrap_or_else(|| panic!("{path} is served and in no document"))["get"];
        assert!(
            op.is_object(),
            "{path} is described under a method the table does not declare"
        );
        assert_eq!(
            op["x-busbar-required-scope"], "read-only",
            "{path} is documented at a scope it is not served at"
        );
        let operation_id = op["operationId"].as_str().expect("an operationId");
        let verb = busbar_core_admin::admin_codec::verbs::resolve("GET", path)
            .expect("the table declares it")
            .verb;
        assert_eq!(
            snake_of(operation_id),
            verb,
            "{path}: the document's operationId is not the table's verb"
        );
    }

    let pinned: json::Value = json::parse_value(
        include_str!(concat!(
            env!("BUSBAR_CORE_DIR"),
            "/../../testing/shadow-oracle/fixtures/openapi-1.5.5.json"
        ))
        .as_bytes(),
    )
    .expect("the pinned fixture is JSON");
    let pinned_paths = pinned["paths"].as_object().expect("it declares paths");
    assert!(
        !pinned_paths
            .iter()
            .any(|(p, _)| p.starts_with("/api/v1/admin/ledger/")),
        "the ledger views are 1.6.0 surface; the pinned 1.5.5 document must not carry them"
    );
}

fn snake_of(operation_id: &str) -> String {
    let mut out = String::new();
    for (i, c) in operation_id.chars().enumerate() {
        if c.is_uppercase() {
            if i != 0 {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn a_configured_name_cannot_break_out_of_the_document() {
    use crate::root::units_admin::{LedgerRow, PricedLedger, RefusedRow};

    let hostile = "a\"b\\c\nd\te\u{1}";
    let ledger = PricedLedger {
        rows: vec![LedgerRow {
            bucket: hostile.to_string(),
            day: A_DAY,
            priced_nanos: 1_000,
            fee_count: 0,
        }],
        refused: vec![RefusedRow {
            bucket: hostile.to_string(),
            day: A_DAY,
            refusal: hostile.to_string(),
        }],
    };
    let parsed: json::Value =
        json::parse_value(render_totals(&ledger).expect("projects").as_bytes())
            .expect("a hostile name still renders JSON");
    assert_eq!(parsed["rows"][0]["bucket"], hostile);
    assert_eq!(parsed["refused"][0]["bucket"], hostile);
    assert_eq!(parsed["refused"][0]["refusal"], hostile);
}

#[cfg(test)]
fn a_seeded_history() -> crate::root::kernel::RootHistory {
    let history = crate::root::kernel::RootHistory::default();
    let opening = busbar_kernel_ledger::cost::RateCard::from_micro_rates(
        [(
            busbar_kernel_ledger::cost::LaneClass::new(
                "gpt",
                busbar_contract::test_units::UNIT_INPUT,
            ),
            2.0,
        )],
        0,
    );
    history.apply(opening, 1_000);
    history
}

#[cfg(test)]
fn a_body(body: json::Value) -> Vec<u8> {
    json::to_vec(&body).expect("the correction serialises")
}

#[cfg(test)]
struct JournalFaults {
    inner: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    refusing: Arc<std::sync::atomic::AtomicBool>,
    paused: std::sync::atomic::AtomicBool,
    uncertain: std::sync::atomic::AtomicUsize,
}
#[cfg(test)]
impl busbar_contract::persistence::PersistenceBackend for JournalFaults {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.inner.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.inner.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.inner.scan(request)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.inner.clock(dataset)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        Box::pin(async move {
            use busbar_contract::persistence::{Decision, Failure};
            use std::sync::atomic::Ordering;
            if self.refusing.load(Ordering::SeqCst) {
                return Err(Failure::Unavailable);
            }
            let decision = self.inner.commit(candidate, key).await?;
            if self.paused.load(Ordering::SeqCst) && matches!(decision, Decision::Applied(_)) {
                self.uncertain.fetch_add(1, Ordering::SeqCst);
                return Err(Failure::Unknown);
            }
            Ok(decision)
        })
    }
}
#[cfg(test)]
struct NativeJournalStore {
    core: Arc<busbar_kernel::persistence::facade::CoreStore>,
    faults: Arc<JournalFaults>,
    node: u64,
}
#[cfg(test)]
impl NativeJournalStore {
    async fn new() -> Self {
        Self::switching(Arc::new(std::sync::atomic::AtomicBool::new(false))).await
    }
    async fn switching(refusing: Arc<std::sync::atomic::AtomicBool>) -> Self {
        assert!(
            !refusing.load(std::sync::atomic::Ordering::SeqCst),
            "enable faults after startup"
        );
        let faults = Arc::new(JournalFaults {
            inner: crate::root::real_store::native_backend().await,
            refusing,
            paused: std::sync::atomic::AtomicBool::new(false),
            uncertain: std::sync::atomic::AtomicUsize::new(0),
        });
        let core = crate::root::real_store::core_over(faults.clone()).await;
        Self {
            core,
            faults,
            node: busbar_kernel::door::op_id().counter(),
        }
    }
    fn refuse(&self, value: bool) {
        self.faults
            .refusing
            .store(value, std::sync::atomic::Ordering::SeqCst);
    }
    fn pause(&self, value: bool) {
        self.faults
            .paused
            .store(value, std::sync::atomic::Ordering::SeqCst);
    }
    fn waiting(&self) -> usize {
        self.faults
            .uncertain
            .load(std::sync::atomic::Ordering::SeqCst)
    }
    async fn book(&self) -> Arc<Mutex<crate::root::durability::Durability>> {
        use busbar_kernel::persistence::journal::runtime::{BufferBudget, RuntimeJournal};
        let budget = BufferBudget {
            records: 16_384,
            bytes: 32 * 1024 * 1024,
        };
        let journal = RuntimeJournal::open(Arc::clone(&self.core), self.node, budget)
            .await
            .expect("native journal opens");
        Arc::new(Mutex::new(
            crate::root::durability::build_on_store(
                &crate::root::durability::DurabilityConfig { data_dir: None },
                self.node,
                journal,
                None,
                budget,
            )
            .await
            .expect("native journal recovery"),
        ))
    }
}

#[cfg(test)]
async fn a_memory_book() -> Arc<Mutex<crate::root::durability::Durability>> {
    NativeJournalStore::new().await.book().await
}

#[cfg(test)]
fn a_journal_over(book: &Arc<Mutex<crate::root::durability::Durability>>) -> AmendmentJournal {
    AmendmentJournal::new(
        Arc::clone(book),
        crate::root::kernel::new_kernel().durability_token(),
    )
}

#[cfg(test)]
fn an_attribution() -> AmendAttribution {
    AmendAttribution {
        principal: "admin".to_string(),
    }
}

#[cfg(test)]
async fn amend_through_a_journal(
    history: &crate::root::kernel::RootHistory,
    body: &[u8],
    arrival_secs: u64,
) -> Result<AdminAnswer, GovernanceError> {
    let book = a_memory_book().await;
    amend_rate_history_effect(
        history,
        Some(&a_journal_over(&book)),
        body,
        arrival_secs,
        &an_attribution(),
    )
    .await
}

#[cfg(test)]
async fn replayed_amendments(
    book: &Arc<Mutex<crate::root::durability::Durability>>,
) -> Vec<AmendmentRecord> {
    let chain = { book.lock().unwrap().chain_at() };
    chain
        .read()
        .await
        .expect("the journal reads back")
        .expect("the journal verifies")
        .iter()
        .filter(|r| r.class == busbar_kernel_wal::RecordClass::Policy)
        .map(|r| amendment_from_body(&r.body).expect("a Policy record is an amendment"))
        .collect()
}

#[cfg(test)]
const ARRIVED: u64 = 86_406;

#[cfg(test)]
fn a_correction_body() -> Vec<u8> {
    a_body(json::json!({
        "effective_from": 0,
        "effective_until": 86_400_000,
        "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": 1.0 } ],
        "reason": "vendor corrected the March price sheet",
    }))
}

#[tokio::test]
async fn amend_rate_history_reports_a_durable_base_change_as_conflict() {
    use busbar_kernel::{
        config::{rate_card::RateCardFields, RateEntryCfg},
        governance::persistence::prices::{EntryAuthor, Outcome},
    };
    use busbar_kernel_ledger::cost::EntryKey;

    let core = crate::root::real_store::core().await;
    let history = crate::root::kernel::RootHistory::default();
    history.keep_in_store(Arc::clone(&core), 7).unwrap();
    let card = RateCardFields {
        rate_card: Some(std::collections::BTreeMap::from([(
            "gpt".into(),
            RateEntryCfg::of([(busbar_contract::test_units::UNIT_INPUT, 2_000)]),
        )])),
        ..RateCardFields::default()
    };
    history.rate_card_applied(&card, "fixture boot");
    history.boot_in_store(None).await.unwrap();
    let local = history.rate_card_store().unwrap();
    local.stop_background().await.unwrap();
    let base = local.own().unwrap().0;
    let mut peer = local.entry(&base).unwrap();
    peer.key = EntryKey::new(base.t_ms() + 1, [8; 8], 0);
    peer.effective_until = Some(86_400_000);
    peer.appended_at = peer.key.t_ms();
    peer.author = EntryAuthor::Amend {
        reason: "ab".repeat(32),
    };
    peer.actor = "peer operator".into();
    peer.base = Some(base);
    peer.writer = 8;
    peer.set_fields = vec!["per_request_fee".into()];
    peer.rate_card.per_request_fee = 8;
    let prices = core.prices();
    let mut plan = prices.prepare(peer, false).await.unwrap();
    assert_eq!(prices.submit(&mut plan).await.unwrap(), Outcome::Applied);

    let result = amend_rate_history_effect(
        &history,
        None,
        &a_correction_body(),
        ARRIVED,
        &an_attribution(),
    )
    .await;
    assert!(matches!(result, Err(GovernanceError::Conflict)));
    assert_eq!(history.len(), 1);
    assert_eq!(prices.snapshot().await.unwrap().entries.len(), 2);
}

#[tokio::test]
async fn amend_rate_history_appends_a_signed_back_dated_correction_and_rewrites_nothing() {
    let history = a_seeded_history();
    let instant = 5_000u64;

    let before = history.pin().expect("the opening pinned");
    let (before_seq, _) = before
        .view()
        .rate_card_at(instant)
        .expect("the opening prices the instant");
    assert_eq!(before_seq, before.seq());

    let answer = amend_through_a_journal(&history, &a_correction_body(), ARRIVED)
        .await
        .expect("the correction applies");
    assert_eq!(answer.status, 200);
    let doc: json::Value = json::parse_value(&answer.body).expect("the answer is JSON");
    assert_eq!(doc["history_seq"], 1);
    assert_eq!(doc["effective_from"], 0);
    assert_eq!(doc["effective_until"], 86_400_000);
    assert_eq!(doc["amended_at"], ARRIVED * 1_000);
    assert!(
        doc.get("operator_fingerprint").is_none(),
        "the answer names no signer: {doc}"
    );
    assert!(
        doc["reason_sha256"].as_str().is_some_and(|s| s.len() == 64),
        "the reason is sealed as its 32-byte SHA-256, hex-encoded"
    );

    assert_eq!(history.len(), 2);
    let after = history.pin().expect("pinned after");
    let view = after.view();
    let entries = view.entries();
    assert_eq!(entries[0].seq(), busbar_kernel_ledger::cost::HistorySeq(0));
    assert_eq!(entries[0].effective_from(), 0);
    assert!(matches!(
        entries[0].author(),
        busbar_kernel_ledger::cost::Author::Config { .. }
    ));

    let (now_seq, _) = view
        .rate_card_at(instant)
        .expect("the correction prices the instant");
    assert_eq!(now_seq, after.seq());
    assert!(
        matches!(
            entries[1].author(),
            busbar_kernel_ledger::cost::Author::Amend { .. }
        ),
        "the appended entry must be an amendment, got {:?}",
        entries[1].author()
    );

    let old = crate::root::kernel::PinnedHistory::for_test_at(
        &after,
        busbar_kernel_ledger::cost::HistorySeq(0),
    );
    let (old_seq, _) = old
        .view()
        .rate_card_at(instant)
        .expect("the old snapshot still prices the instant");
    assert_eq!(old_seq, before.seq());
}

#[tokio::test]
async fn amend_rate_history_refuses_a_correction_that_names_a_currency() {
    for named in [
        json::json!("JPY"),
        json::json!("USD"),
        json::json!("nonsense"),
        json::json!(null),
    ] {
        let history = a_seeded_history();
        let body = a_body(json::json!({
            "effective_from": 0,
            "effective_until": 86_400_000,
            "currency": named,
            "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": 1.0 } ],
            "reason": "vendor corrected the March price sheet",
        }));
        let err = amend_through_a_journal(&history, &body, ARRIVED)
            .await
            .expect_err("a correction naming a currency must be refused");
        assert!(
            matches!(err, GovernanceError::Validation),
            "a correction naming {named} must refuse Validation, got {err:?}"
        );
        assert_eq!(
            history.len(),
            1,
            "a refused correction appends nothing: {named}"
        );
    }

    let history = a_seeded_history();
    amend_through_a_journal(&history, &a_correction_body(), ARRIVED)
        .await
        .expect("the same correction with no `currency` key applies");
    assert_eq!(history.len(), 2);
}

#[test]
fn the_canonical_amend_payload_names_no_currency() {
    let body = json::json!({
        "effective_from": 0,
        "effective_until": 86_400_000,
        "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": 1.0 } ],
        "reason": "vendor corrected the March price sheet",
    });
    let payload = canonical_amend_payload(body.as_object().expect("an object"));
    let text = String::from_utf8(payload).expect("the payload is text");
    assert!(
        !text.contains("currency"),
        "the signed payload still names a currency: {text}"
    );

    assert!(text.starts_with("busbar/amend-rate-history/v2\n"), "{text}");
    for key in [
        "effective_from=",
        "effective_until=",
        "per_request_fee=",
        "reason_sha256=",
        "rates=",
    ] {
        assert!(text.contains(key), "the payload dropped {key}: {text}");
    }
}

/// The amendment API keeps the reason's SHA-256, not its text (`kernel_verbs.rs`, openapi): the
/// canonical payload stored in the policy journal carries the hash, never the operator's words.
#[test]
fn the_canonical_amend_payload_keeps_the_reason_hash_not_its_text() {
    let reason = "vendor corrected the March price sheet";
    let body = json::json!({
        "effective_from": 0,
        "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": 1.0 } ],
        "reason": reason,
    });
    let payload = canonical_amend_payload(body.as_object().expect("an object"));
    let text = String::from_utf8(payload).expect("the payload is text");
    assert!(
        !text.contains(reason),
        "the signed payload carries the reason text: {text}"
    );
    let hash = hex::encode(busbar_contract::digest::sha256(reason.as_bytes()));
    assert!(
        text.contains(&format!("reason_sha256=\"{hash}\"\n")),
        "the signed payload names the reason by its SHA-256: {text}"
    );
}

#[tokio::test]
async fn amend_rate_history_refuses_a_negative_fee_and_appends_nothing() {
    for fee in [-1_i64, -5, i64::MIN] {
        let history = a_seeded_history();
        let body = a_body(json::json!({
            "effective_from": 0,
            "effective_until": 86_400_000,
            "per_request_fee": fee,
            "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": 1.0 } ],
            "reason": "vendor corrected the March price sheet",
        }));
        let err = amend_through_a_journal(&history, &body, ARRIVED)
            .await
            .expect_err("a correction carrying a negative fee must be refused");
        assert!(
            matches!(err, GovernanceError::Validation),
            "fee {fee} must refuse Validation, got {err:?}"
        );
        assert_eq!(history.len(), 1, "a refused fee {fee} appends nothing");
    }

    for fee in [5_i64, 0] {
        let history = a_seeded_history();
        let body = a_body(json::json!({
            "effective_from": 0,
            "effective_until": 86_400_000,
            "per_request_fee": fee,
            "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": 1.0 } ],
            "reason": "vendor corrected the March price sheet",
        }));
        amend_through_a_journal(&history, &body, ARRIVED)
            .await
            .expect("a non-negative fee applies");
        assert_eq!(history.len(), 2);
        let pinned = history.pin().expect("pinned");
        let view = pinned.view();
        let (_, card) = view
            .rate_card_at(5_000)
            .expect("the correction prices its window");
        assert_eq!(card.fee(), fee, "the sealed fee is the signed fee");
    }
}

#[cfg(test)]
fn a_full_card_history() -> crate::root::kernel::RootHistory {
    let history = crate::root::kernel::RootHistory::default();
    let card = busbar_kernel_ledger::cost::RateCard::from_config(
        Some([
            (
                "gpt",
                [
                    (
                        busbar_contract::test_units::UNIT_INPUT,
                        busbar_kernel_ledger::cost::representable_nano_rate(2.0),
                    ),
                    (
                        busbar_contract::test_units::UNIT_OUTPUT,
                        busbar_kernel_ledger::cost::representable_nano_rate(8.0),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_READ,
                        busbar_kernel_ledger::cost::representable_nano_rate(0.5),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_WRITE,
                        busbar_kernel_ledger::cost::representable_nano_rate(2.5),
                    ),
                ],
            ),
            (
                "claude",
                [
                    (
                        busbar_contract::test_units::UNIT_INPUT,
                        busbar_kernel_ledger::cost::representable_nano_rate(3.0),
                    ),
                    (
                        busbar_contract::test_units::UNIT_OUTPUT,
                        busbar_kernel_ledger::cost::representable_nano_rate(15.0),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_READ,
                        busbar_kernel_ledger::cost::representable_nano_rate(0.3),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_WRITE,
                        busbar_kernel_ledger::cost::representable_nano_rate(3.75),
                    ),
                ],
            ),
            (
                "plane-b\u{1f}search",
                [
                    (
                        busbar_contract::test_units::UNIT_INPUT,
                        busbar_kernel_ledger::cost::representable_nano_rate(5.0),
                    ),
                    (
                        busbar_contract::test_units::UNIT_OUTPUT,
                        busbar_kernel_ledger::cost::representable_nano_rate(6.0),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_READ,
                        busbar_kernel_ledger::cost::representable_nano_rate(0.0),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_WRITE,
                        busbar_kernel_ledger::cost::representable_nano_rate(0.0),
                    ),
                ],
            ),
        ]),
        3,
    );
    history.apply(card, 1_000);
    history
}

#[cfg(test)]
fn priced_at(
    history: &crate::root::kernel::RootHistory,
    lane: &str,
    class: &str,
    count: u64,
    fee_count: u64,
    at: u64,
) -> Result<u128, busbar_kernel_ledger::cost::MoneyError> {
    use busbar_kernel_ledger::cost::{nanos_of_exact, whole, Tally, STANDARD_TIER_BP};
    let pinned = history.pin().expect("a history");
    let mut tally = Tally::in_view(pinned.view());
    tally.row(
        lane,
        at,
        STANDARD_TIER_BP,
        [(class, whole(count))],
        whole(fee_count),
    )?;
    nanos_of_exact(tally.exact()?)
}

#[tokio::test]
async fn a_correction_of_one_cell_keeps_every_other_price_and_the_fee() {
    let history = a_full_card_history();
    let inside = 5_000;
    let outside = 100_000_000;

    let configured = |history: &crate::root::kernel::RootHistory, lane: &str, class: &str| {
        priced_at(history, lane, class, 1_000, 1, outside).expect("the configured card prices it")
    };
    let gpt_output = configured(&history, "gpt", "output");
    let claude_input = configured(&history, "claude", "input");
    let plane_b_input = configured(&history, "plane-b\u{1f}search", "input");

    amend_through_a_journal(&history, &a_correction_body(), ARRIVED)
        .await
        .expect("the correction applies");

    assert_eq!(
        priced_at(&history, "gpt", "input", 1_000, 1, inside).expect("the corrected cell prices"),
        1_000_000 + 30_000_000,
        "the corrected rate and the configured fee"
    );

    for (lane, class, want) in [
        ("gpt", "output", gpt_output),
        ("claude", "input", claude_input),
        ("plane-b\u{1f}search", "input", plane_b_input),
    ] {
        assert_eq!(
            priced_at(&history, lane, class, 1_000, 1, inside),
            Ok(want),
            "{lane}/{class} inside the corrected window prices at the configured card, fee included"
        );
    }
    assert_eq!(
        configured(&history, "gpt", "input"),
        2_000_000 + 30_000_000,
        "outside the window the configured card still prices the corrected cell"
    );
}

#[tokio::test]
async fn a_fee_or_plane_correction_moves_only_what_it_names() {
    let history = a_full_card_history();
    let body = a_body(json::json!({
        "effective_from": 0,
        "effective_until": 86_400_000,
        "per_request_fee": 7,
        "rates": [ { "lane": "plane-b\u{1f}search", "class": "input", "micro_per_unit": 9.0 } ],
        "reason": "vendor corrected the March price sheet",
    }));
    amend_through_a_journal(&history, &body, ARRIVED)
        .await
        .expect("the correction applies");
    assert_eq!(
        priced_at(&history, "gpt", "output", 1_000, 1, 5_000),
        Ok(8_000_000 + 70_000_000),
        "gpt/output keeps its configured rate; the fee is the corrected 7"
    );
    assert_eq!(
        priced_at(&history, "plane-b\u{1f}search", "input", 1_000, 0, 5_000),
        Ok(9_000_000),
        "the plane's own cell is corrected"
    );
    assert_eq!(
        priced_at(&history, "plane-b\u{1f}search", "output", 1_000, 0, 5_000),
        Ok(6_000_000),
        "the plane's other cell is kept"
    );
}

fn a_card_at(micro_per_unit: f64, fee_minor: i64) -> busbar_kernel_ledger::cost::RateCard {
    busbar_kernel_ledger::cost::RateCard::from_micro_rates(
        [(
            busbar_kernel_ledger::cost::LaneClass::new(
                "gpt",
                busbar_contract::test_units::UNIT_INPUT,
            ),
            micro_per_unit,
        )],
        fee_minor,
    )
}

#[tokio::test]
async fn a_correction_across_a_card_boundary_or_onto_an_absent_plane_is_refused() {
    let history = a_full_card_history();
    history.apply(a_card_at(4.0, 0), 6_000);
    let before = history.len();
    let refused = amend_through_a_journal(&history, &a_correction_body(), ARRIVED + 1).await;
    assert!(
        matches!(refused, Err(GovernanceError::Validation)),
        "{refused:?}"
    );
    assert_eq!(
        history.len(),
        before,
        "a refused correction appends nothing"
    );

    let history = a_full_card_history();
    let body = a_body(json::json!({
        "effective_from": 0,
        "effective_until": 86_400_000,
        "rates": [ { "lane": "plane-c\u{1f}hop", "class": "bytes", "micro_per_unit": 1.0 } ],
        "reason": "vendor corrected the March price sheet",
    }));
    let refused = amend_through_a_journal(&history, &body, ARRIVED).await;
    assert!(
        matches!(refused, Err(GovernanceError::Validation)),
        "{refused:?}"
    );
    assert_eq!(history.len(), 1, "a refused correction appends nothing");
}

#[cfg(test)]
const DAY_MS: u64 = 86_400_000;
#[cfg(test)]
const HOUR_MS: u64 = 3_600_000;

#[cfg(test)]
fn a_window_correction(from: u64, until: Option<u64>) -> Vec<u8> {
    a_body(json::json!({
        "effective_from": from,
        "effective_until": until,
        "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": 1.0 } ],
        "reason": "vendor corrected the March price sheet",
    }))
}

#[cfg(test)]
async fn amend_at(
    history: &crate::root::kernel::RootHistory,
    body: &[u8],
    arrival_ms: u64,
) -> (Result<AdminAnswer, GovernanceError>, usize) {
    let book = a_memory_book().await;
    let result = amend_rate_history_effect(
        history,
        Some(&a_journal_over(&book)),
        body,
        arrival_ms / 1_000,
        &an_attribution(),
    )
    .await;
    let records = replayed_amendments(&book).await.len();
    (result, records)
}

#[tokio::test]
async fn a_correction_that_would_cut_inside_a_stored_row_is_refused() {
    let arrival = 2 * DAY_MS + 10 * HOUR_MS;
    for (from, until) in [
        (DAY_MS + 12 * HOUR_MS, Some(DAY_MS + 18 * HOUR_MS)),
        (DAY_MS, Some(DAY_MS + 6 * HOUR_MS)),
        (DAY_MS + 12 * HOUR_MS, None),
        (2 * DAY_MS + 12 * HOUR_MS, Some(3 * DAY_MS + 6 * HOUR_MS)),
    ] {
        let history = a_seeded_history();
        let (result, records) =
            amend_at(&history, &a_window_correction(from, until), arrival).await;
        assert!(
            matches!(result, Err(GovernanceError::Validation)),
            "[{from}, {until:?}) cuts inside a row and must be refused: {result:?}"
        );
        assert_eq!(history.len(), 1, "[{from}, {until:?}): nothing appended");
        assert_eq!(records, 0, "[{from}, {until:?}): nothing recorded");
    }
}

/// A March correction whose `rates` are `rows`, each a JSON object's text.
#[cfg(test)]
fn a_rates_correction(rows: &[String]) -> Vec<u8> {
    format!(
        r#"{{"effective_from":0,"effective_until":86400000,"rates":[{}],"reason":"vendor corrected the March price sheet"}}"#,
        rows.join(",")
    )
    .into_bytes()
}

#[cfg(test)]
fn a_rate_row(micro: u32) -> String {
    format!(r#"{{"lane":"gpt","class":"input","micro_per_unit":{micro}.0}}"#)
}

#[tokio::test]
async fn a_correction_with_more_rate_rows_than_the_cap_is_refused_and_records_nothing() {
    let history = a_seeded_history();
    let rows: Vec<String> = (0..=MAX_AMEND_RATES).map(|_| a_rate_row(1)).collect();
    let (result, records) = amend_at(&history, &a_rates_correction(&rows), ARRIVED * 1_000).await;
    assert!(
        matches!(result, Err(GovernanceError::Validation)),
        "{} rows is past the cap and must be refused: {result:?}",
        MAX_AMEND_RATES + 1
    );
    assert_eq!(history.len(), 1, "nothing appended");
    assert_eq!(records, 0, "nothing recorded in the journal");
}

#[tokio::test]
async fn a_correction_naming_one_lane_and_class_twice_is_refused_and_records_nothing() {
    let history = a_seeded_history();
    let rows = [a_rate_row(1), a_rate_row(3)];
    let (result, records) = amend_at(&history, &a_rates_correction(&rows), ARRIVED * 1_000).await;
    assert!(
        matches!(result, Err(GovernanceError::Validation)),
        "a duplicate (lane, class) row must be refused: {result:?}"
    );
    assert_eq!(history.len(), 1, "nothing appended");
    assert_eq!(records, 0, "nothing recorded in the journal");
}

#[tokio::test]
async fn a_correction_on_row_boundaries_applies() {
    let arrival = 2 * DAY_MS + 10 * HOUR_MS;
    for (from, until) in [(DAY_MS, Some(2 * DAY_MS)), (0, Some(2 * DAY_MS))] {
        let history = a_seeded_history();
        let (result, records) =
            amend_at(&history, &a_window_correction(from, until), arrival).await;
        assert!(
            result.is_ok(),
            "[{from}, {until:?}) cuts no row: {result:?}"
        );
        assert_eq!((history.len(), records), (2, 1), "[{from}, {until:?})");
    }

    let era = DAY_MS;
    let history = a_seeded_history();
    history.apply(a_card_at(4.0, 0), era);
    let (result, records) = amend_at(
        &history,
        &a_window_correction(era, Some(2 * DAY_MS)),
        arrival,
    )
    .await;
    assert!(
        result.is_ok(),
        "a config apply at a Store bucket boundary permits the complete bucket: {result:?}"
    );
    assert_eq!((history.len(), records), (3, 1));
}

#[tokio::test]
async fn a_config_apply_inside_a_bucket_does_not_permit_a_partial_bucket_correction() {
    let era = DAY_MS + 12 * HOUR_MS;
    let history = a_seeded_history();
    history.apply(a_card_at(4.0, 0), era);
    let (result, records) = amend_at(
        &history,
        &a_window_correction(era, Some(2 * DAY_MS)),
        2 * DAY_MS + 10 * HOUR_MS,
    )
    .await;
    assert!(matches!(result, Err(GovernanceError::Validation)));
    assert_eq!((history.len(), records), (2, 0));
}

#[tokio::test]
async fn an_open_ended_amend_or_one_ending_after_its_arrival_is_refused() {
    let arrival = 2 * DAY_MS + 10 * HOUR_MS;
    for (from, until) in [
        (DAY_MS, None),
        (0, Some(3 * DAY_MS)),
        (DAY_MS, Some(arrival + 1)),
    ] {
        let history = a_seeded_history();
        let (result, records) =
            amend_at(&history, &a_window_correction(from, until), arrival).await;
        assert!(
            matches!(result, Err(GovernanceError::Validation)),
            "[{from}, {until:?}) arriving at {arrival} must be refused: {result:?}"
        );
        assert_eq!(
            (history.len(), records),
            (1, 0),
            "nothing appended or recorded"
        );
    }
}

#[tokio::test]
async fn a_future_dated_correction_is_refused_and_appends_nothing() {
    let arrival = 2 * DAY_MS + 10 * HOUR_MS;
    let future = (3 * DAY_MS, Some(4 * DAY_MS));
    for (from, until) in [
        future,
        (2 * DAY_MS + 12 * HOUR_MS, Some(2 * DAY_MS + 18 * HOUR_MS)),
        (2 * DAY_MS + 10 * HOUR_MS + 1_000, None),
    ] {
        let history = a_seeded_history();
        let (result, records) =
            amend_at(&history, &a_window_correction(from, until), arrival).await;
        assert!(
            matches!(result, Err(GovernanceError::Validation)),
            "[{from}, {until:?}) opens after the arrival at {arrival} and must be refused: {result:?}"
        );
        assert_eq!(history.len(), 1, "[{from}, {until:?}): nothing appended");
        assert_eq!(records, 0, "[{from}, {until:?}): nothing recorded");
    }

    let history = a_seeded_history();
    let (result, records) = amend_at(
        &history,
        &a_window_correction(future.0, future.1),
        4 * DAY_MS + HOUR_MS,
    )
    .await;
    assert!(
        result.is_ok(),
        "the same window, once past, applies: {result:?}"
    );
    assert_eq!((history.len(), records), (2, 1));
}

#[tokio::test]
async fn a_replayed_signed_correction_is_refused_and_appends_nothing() {
    let book = a_memory_book().await;
    let journal = a_journal_over(&book);
    let history = a_seeded_history();
    let first = a_priced_correction(5, json::json!(1.5));
    let apply = async |body: &[u8], arrival_secs: u64| {
        amend_rate_history_effect(
            &history,
            Some(&journal),
            body,
            arrival_secs,
            &an_attribution(),
        )
        .await
    };
    apply(&first, ARRIVED)
        .await
        .expect("the first correction applies");
    apply(&a_priced_correction(9, json::json!(3.0)), ARRIVED + 1)
        .await
        .expect("a later correction of the same window applies");
    assert_eq!(history.len(), 3);

    let replayed = apply(&first, ARRIVED + 2).await;
    assert!(
        matches!(replayed, Err(GovernanceError::Conflict)),
        "the first correction's signed bytes, sent again, must be refused: {replayed:?}"
    );
    assert_eq!(history.len(), 3, "a replay appends nothing");
    assert_eq!(
        replayed_amendments(&book).await.len(),
        2,
        "a replay records nothing"
    );
    let pinned = history.pin().expect("pinned");
    let view = pinned.view();
    let (seq, card) = view.rate_card_at(1_000).expect("the window is priced");
    assert_eq!(seq, view.seq().expect("the latest correction has a key"));
    assert_eq!(
        card.fee(),
        9,
        "the later correction still prices the window"
    );
}

#[cfg(test)]
struct AmendScratch(std::path::PathBuf, NativeJournalStore);

#[cfg(test)]
impl AmendScratch {
    async fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "busbar-amend-journal-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch directory");
        AmendScratch(path, NativeJournalStore::new().await)
    }

    async fn book(&self) -> Arc<Mutex<crate::root::durability::Durability>> {
        self.1.book().await
    }
}

#[cfg(test)]
impl Drop for AmendScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
fn a_priced_correction(fee: i64, micro: json::Value) -> Vec<u8> {
    a_body(json::json!({
        "effective_from": 0,
        "effective_until": 86_400_000,
        "per_request_fee": fee,
        "rates": [ { "lane": "gpt", "class": "input", "micro_per_unit": micro } ],
        "reason": "vendor corrected the March price sheet",
    }))
}

#[tokio::test]
async fn a_sealed_amendment_survives_a_restart_with_its_figures() {
    let scratch = AmendScratch::new("restart").await;
    {
        let book = scratch.book().await;
        let history = a_seeded_history();
        amend_rate_history_effect(
            &history,
            Some(&a_journal_over(&book)),
            &a_priced_correction(5, json::json!(1.5)),
            ARRIVED,
            &an_attribution(),
        )
        .await
        .expect("the correction applies");
    }

    let restarted = scratch.book().await;
    assert!(restarted.lock().unwrap().durable_in_store());
    assert_eq!(std::fs::read_dir(&scratch.0).unwrap().count(), 0);
    let records = replayed_amendments(&restarted).await;
    assert_eq!(records.len(), 1, "the amendment survived the restart");
    let record = &records[0];
    assert_eq!(record.effective_from, 0);
    assert_eq!(record.effective_until, Some(86_400_000));
    assert_eq!(record.amended_at_ms, ARRIVED * 1_000);
    assert_eq!(record.sealed_fee, 5);
    assert_eq!(
        record.rates,
        vec![("gpt".to_string(), "input".to_string(), Some(1_500))],
        "1.5 micro per unit is sealed as 1500 nano per unit"
    );
    assert_eq!(record.operator_fingerprint, "");
    assert_eq!(record.principal, "admin");
    assert_eq!(record.dual_control, "single");
    assert_eq!(record.signature, "");
    assert!(
        record
            .signed_payload
            .starts_with(b"busbar/amend-rate-history/v2\n"),
        "the record keeps the correction's canonical bytes"
    );
}

#[tokio::test]
async fn a_correction_rate_is_sealed_as_an_exact_integer_or_refused() {
    for (micro, nanos) in [
        (json::json!(1.5), 1_500),
        (json::json!(0.001), 1),
        (json::json!(2e-3), 2),
        (json::json!(7), 7_000),
        (json::json!(0.0), 0),
    ] {
        let scratch = AmendScratch::new("exact-rate").await;
        let book = scratch.book().await;
        amend_rate_history_effect(
            &a_seeded_history(),
            Some(&a_journal_over(&book)),
            &a_priced_correction(0, micro.clone()),
            ARRIVED,
            &an_attribution(),
        )
        .await
        .unwrap_or_else(|e| panic!("{micro} is exactly {nanos} nano-units: {e:?}"));
        let records = replayed_amendments(&book).await;
        assert_eq!(
            records[0].rates,
            vec![("gpt".to_string(), "input".to_string(), Some(nanos))],
            "{micro} micro per unit is sealed as exactly {nanos} nano per unit"
        );
    }
    for micro in [
        json::json!(0.0001),
        json::json!(0.0015),
        json::json!(-1.0),
        json::json!(1e30),
        json::json!("1.5"),
    ] {
        let scratch = AmendScratch::new("inexact-rate").await;
        let book = scratch.book().await;
        let history = a_seeded_history();
        let before = history.history().expect("a history").len();
        let refused = amend_rate_history_effect(
            &history,
            Some(&a_journal_over(&book)),
            &a_priced_correction(0, micro.clone()),
            ARRIVED,
            &an_attribution(),
        )
        .await;
        assert!(
            matches!(refused, Err(GovernanceError::Validation)),
            "{micro} is not an exact integer of nano-units and must be refused: {refused:?}"
        );
        assert_eq!(
            history.history().expect("a history").len(),
            before,
            "{micro}: a refused correction appends nothing to the history"
        );
        assert!(
            replayed_amendments(&book).await.is_empty(),
            "{micro}: a refused correction journals nothing"
        );
    }
}

#[tokio::test]
async fn a_thousand_later_amendments_do_not_erase_the_first() {
    let scratch = AmendScratch::new("volume").await;
    {
        let book = scratch.book().await;
        let journal = a_journal_over(&book);
        let history = a_seeded_history();
        amend_rate_history_effect(
            &history,
            Some(&journal),
            &a_priced_correction(7, json::json!(2.0)),
            ARRIVED,
            &an_attribution(),
        )
        .await
        .expect("the first correction applies");

        for fee in 8..1_008 {
            amend_rate_history_effect(
                &history,
                Some(&journal),
                &a_priced_correction(fee, json::json!(1.0)),
                ARRIVED + 1,
                &an_attribution(),
            )
            .await
            .expect("a later correction applies");
        }
    }
    let restarted = scratch.book().await;
    assert!(restarted.lock().unwrap().durable_in_store());
    assert_eq!(std::fs::read_dir(&scratch.0).unwrap().count(), 0);
    let records = replayed_amendments(&restarted).await;
    assert_eq!(records.len(), 1_001, "every amendment is on the journal");
    assert_eq!(
        records[0].sealed_fee, 7,
        "the first amendment is still first"
    );
    assert_eq!(
        records[0].rates,
        vec![("gpt".to_string(), "input".to_string(), Some(2_000))]
    );
    assert_eq!(records[0].amended_at_ms, ARRIVED * 1_000);
}

#[tokio::test]
async fn an_amendment_with_no_journal_bound_is_refused_and_appends_nothing() {
    let history = a_seeded_history();
    let err = amend_rate_history_effect(
        &history,
        None,
        &a_correction_body(),
        ARRIVED,
        &an_attribution(),
    )
    .await
    .expect_err("no journal, no amendment");
    assert!(matches!(err, GovernanceError::Store));
    assert_eq!(history.len(), 1);

    let book = a_memory_book().await;
    amend_rate_history_effect(
        &history,
        Some(&a_journal_over(&book)),
        &a_correction_body(),
        ARRIVED,
        &an_attribution(),
    )
    .await
    .expect("with a journal the correction applies");
    assert_eq!(history.len(), 2);
    assert_eq!(replayed_amendments(&book).await.len(), 1);
}

#[tokio::test]
async fn a_refused_amendment_leaves_no_record() {
    let book = a_memory_book().await;
    let history = a_seeded_history();
    amend_rate_history_effect(
        &history,
        Some(&a_journal_over(&book)),
        &a_priced_correction(-5, json::json!(1.0)),
        ARRIVED,
        &an_attribution(),
    )
    .await
    .expect_err("refused");
    assert_eq!(history.len(), 1);
    assert!(replayed_amendments(&book).await.is_empty());
}

#[tokio::test]
async fn amend_rate_history_refuses_a_correction_that_names_no_reason_window_or_price() {
    let cases: &[json::Value] = &[
        json::json!({ "effective_from": 1, "rates": [{"lane":"gpt","class":"input","micro_per_unit":1.0}] }),
        json::json!({ "effective_from": 9, "effective_until": 1, "rates": [{"lane":"gpt","class":"input","micro_per_unit":1.0}], "reason": "r" }),
        json::json!({ "effective_from": 1, "reason": "r" }),
        json::json!({ "rates": [{"lane":"gpt","class":"input","micro_per_unit":1.0}], "reason": "r" }),
    ];
    for case in cases {
        let history = a_seeded_history();
        let body = json::to_vec(case).expect("serialises");
        let err = amend_through_a_journal(&history, &body, ARRIVED)
            .await
            .expect_err("a malformed correction must be refused");
        assert!(
            matches!(err, GovernanceError::Validation),
            "{case} must refuse Validation, got {err:?}"
        );
        assert_eq!(
            history.len(),
            1,
            "a refused correction appends nothing: {case}"
        );
    }

    let history = a_seeded_history();
    assert!(matches!(
        amend_through_a_journal(&history, b"not json", ARRIVED).await,
        Err(GovernanceError::Validation)
    ));
    assert_eq!(history.len(), 1);
}

#[tokio::test]
async fn amend_rate_history_refuses_when_there_is_no_history_to_amend() {
    let empty = crate::root::kernel::RootHistory::default();
    let err = amend_through_a_journal(&empty, &a_correction_body(), ARRIVED)
        .await
        .expect_err("an empty history cannot be amended");
    assert!(matches!(err, GovernanceError::NotFound));
    assert_eq!(empty.len(), 0);
}

#[tokio::test]
async fn amend_rate_history_applies_a_correction_that_carries_no_signature() {
    let history = a_seeded_history();
    let body = a_correction_body();
    let doc: json::Value = json::parse_value(&body).expect("the body is JSON");
    assert!(doc.get("signature").is_none() && doc.get("operator_fingerprint").is_none());
    let answer = amend_through_a_journal(&history, &body, ARRIVED)
        .await
        .expect("an unsigned correction applies");
    assert_eq!(answer.status, 200);
    let doc: json::Value = json::parse_value(&answer.body).expect("JSON");
    assert!(
        doc.get("operator_fingerprint").is_none(),
        "the answer names no signer: {doc}"
    );
    assert_eq!(history.len(), 2, "the correction appended one entry");
}

#[tokio::test]
async fn amend_rate_history_ignores_a_signature_a_body_still_carries() {
    let history = a_seeded_history();
    let mut doc: json::Value = json::parse_value(&a_correction_body()).expect("the body is JSON");
    doc["operator_fingerprint"] = json::json!("a-fingerprint-nothing-checks");
    doc["signature"] = json::json!("00".repeat(64));
    let answer = amend_through_a_journal(&history, &a_body(doc), ARRIVED)
        .await
        .expect("a body carrying a stale signature still applies");
    let doc: json::Value = json::parse_value(&answer.body).expect("JSON");
    assert!(
        doc.get("operator_fingerprint").is_none(),
        "the answer names no signer: {doc}"
    );
}

#[tokio::test]
async fn a_signed_record_verifies_against_the_served_audit_keys() {
    use busbar_contract::caps::{OriginKind, Outcome as UnitOutcome, UnitKey};
    use busbar_kernel_audit::{
        Audit as _, AuditChain, AuditInputs, AuditVerifyingKey, Controls, FinishClass, OpClassId,
        OutcomeFacts, Subject, Usage, What,
    };

    let inputs = || AuditInputs {
        subject: Subject::PrincipalId("pseudonym-keyset".into()),
        what: What {
            unit_key: UnitKey::new(1),
            incarnation: 0,
            op_class: OpClassId::new("chat.completion"),
            destination: Some("upstream-a".into()),
            parent: None,
            pre_hook_head: None,
            post_hook_head: None,
        },
        wall: 1_700_000_001,
        mono: 1_000,
        origin: crate::root::kernel::new_kernel().origin(OriginKind::Client),
        outcome: OutcomeFacts {
            unit_end: UnitOutcome::Completed,
            step: None,
            finish: FinishClass::Complete,
            hook_failed: false,
            emission_delta: 0,
            stale_policy: false,
        },
        usage: Usage {
            lines: Vec::new(),
            tier_bp: 10_000,
            fee_count: 1,
            rate_card_version: Some([1; 20]),
            bucket_chain_ref: "chain:free".into(),
        },
        controls: Controls::default(),
        correlation_label: None,
        unit: busbar_kernel_audit::UnitFacts::default(),
    };
    let audit_token = an_audit_pass();
    let served_keys = async |units: crate::root::kernel::ProductionUnits| -> Vec<String> {
        let node = AdminNode::new(crate::root::kernel::new_kernel(), units);
        let served: json::Value = json::parse_value(
            &node
                .answer(a_ledger_request("/api/v1/admin/audit/keys"))
                .await
                .body,
        )
        .expect("valid JSON");
        served["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|k| k["public_key"].as_str().expect("public_key").to_string())
            .collect()
    };

    let units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        operator_door(),
    )
    .await;
    let record = {
        let mut durability = units.durability.lock().expect("durability lock");
        durability.record.seal(inputs(), &audit_token)
    };
    assert!(
        served_keys(units).await.is_empty(),
        "a keyless node publishes no key"
    );
    assert!(record.signature.is_none());

    let units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(AnsweringDispatch),
        operator_door(),
    )
    .await;
    let record = {
        let mut durability = units.durability.lock().expect("durability lock");
        crate::root::keyset::bind_ephemeral(&mut durability).expect("the keyset binds");
        durability.record.seal(inputs(), &audit_token)
    };
    let published = served_keys(units).await;
    assert_eq!(published.len(), 1, "the one deployment key is published");
    let key = AuditVerifyingKey::from_hex(&published[0]).expect("a published public key");
    assert_eq!(record.key_id.as_deref(), Some(key.key_id()));
    AuditChain::verify_signature(&record, &key)
        .expect("the signed record verifies against the served key");
}

#[cfg(test)]
async fn a_book_over_the_store(
    slots: &NativeJournalStore,
) -> Arc<Mutex<crate::root::durability::Durability>> {
    slots.book().await
}

#[cfg(test)]
fn status_and_body(answer: &AdminAnswer) -> (u16, String) {
    (
        answer.status,
        String::from_utf8_lossy(&answer.body).into_owned(),
    )
}

#[tokio::test]
async fn a_correction_on_a_node_with_no_data_dir_is_kept_by_the_store_and_survives_a_restart() {
    let slots = NativeJournalStore::new().await;
    {
        let book = a_book_over_the_store(&slots).await;
        let answered = amend_rate_history_effect(
            &a_seeded_history(),
            Some(&a_journal_over(&book)),
            &a_priced_correction(5, json::json!(1.5)),
            ARRIVED,
            &an_attribution(),
        )
        .await
        .expect("the correction applies");
        let (status, body) = status_and_body(&answered);
        assert_eq!(status, 200, "{body}");
    }
    let restarted = a_book_over_the_store(&slots).await;
    let records = replayed_amendments(&restarted).await;
    assert_eq!(
        records.len(),
        1,
        "the store kept the amendment and the restart read it back"
    );
    assert_eq!(records[0].sealed_fee, 5);
}

#[tokio::test]
async fn a_correction_the_store_refuses_answers_503_with_the_reason() {
    let slots = NativeJournalStore::new().await;
    slots.refuse(true);
    let book = a_book_over_the_store(&slots).await;
    let answered = amend_rate_history_effect(
        &a_seeded_history(),
        Some(&a_journal_over(&book)),
        &a_priced_correction(5, json::json!(1.5)),
        ARRIVED,
        &an_attribution(),
    )
    .await
    .expect("an answer, not an error");
    let (status, body) = status_and_body(&answered);
    assert_eq!(status, 503, "{body}");
    assert!(
        body.contains("sealed at journal position")
            && body.contains("not yet kept by the store: Pending")
            && body.contains("do not re-submit"),
        "the native journal retains the correction instead of claiming durable success: {body}"
    );

    let before = book.lock().unwrap().journal.next_seq();
    let again = amend_rate_history_effect(
        &a_seeded_history(),
        Some(&a_journal_over(&book)),
        &a_priced_correction(6, json::json!(2)),
        ARRIVED + 1,
        &an_attribution(),
    )
    .await
    .expect("an answer");
    assert_eq!(status_and_body(&again).0, 503);
    assert_eq!(
        book.lock().unwrap().journal.next_seq(),
        before,
        "nothing is recorded while the store refuses"
    );
}

#[tokio::test]
async fn commit_upgrade_answers_only_once_the_store_kept_its_record() {
    let body = json::to_vec(&json::json!({ "version": bound::RUNNING_RELEASE })).expect("json");

    let refusing = NativeJournalStore::new().await;
    refusing.refuse(true);
    let book = a_book_over_the_store(&refusing).await;
    let answer =
        bound::commit_upgrade_effect(&body, 1_700_000_000, "admin", Some(&a_journal_over(&book)))
            .await
            .expect("an answer");
    assert_eq!(
        answer.status,
        503,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let pending = String::from_utf8_lossy(&answer.body);
    assert!(
        pending.contains("sealed at journal position")
            && pending.contains("not yet kept by the store: Pending")
            && pending.contains("do not re-submit"),
        "the unconfirmed commit stays retained: {pending}"
    );

    let taking = NativeJournalStore::new().await;
    let book = a_book_over_the_store(&taking).await;
    let answer =
        bound::commit_upgrade_effect(&body, 1_700_000_000, "admin", Some(&a_journal_over(&book)))
            .await
            .expect("an answer");
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    assert!(book.lock().unwrap().journal.next_seq() > 1);
}

#[cfg(test)]
async fn a_book_whose_store_switches(
    refusing: &Arc<std::sync::atomic::AtomicBool>,
) -> Arc<Mutex<crate::root::durability::Durability>> {
    NativeJournalStore::switching(Arc::clone(refusing))
        .await
        .book()
        .await
}

#[cfg(test)]
async fn append_the_next_record(book: &Arc<Mutex<crate::root::durability::Durability>>) {
    let journal = Arc::clone(&book.lock().unwrap().journal);
    let run = journal
        .stage_run(&[
            busbar_kernel_wal::Entry::new(busbar_kernel_wal::RecordClass::Load, vec![1]).at(7, 0),
        ])
        .expect("stage exact next record");
    journal
        .confirm(&run)
        .await
        .expect("native Store confirms original runs before the next record");
}

#[tokio::test]
async fn a_correction_the_journal_retained_is_in_force_and_answered_not_yet_kept() {
    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let book = a_book_whose_store_switches(&refusing).await;
    refusing.store(true, std::sync::atomic::Ordering::SeqCst);
    let history = a_seeded_history();
    let answered = amend_rate_history_effect(
        &history,
        Some(&a_journal_over(&book)),
        &a_priced_correction(5, json::json!(1.5)),
        ARRIVED,
        &an_attribution(),
    )
    .await
    .expect("a correction the journal chained is answered, never refused as unrecorded");
    let (status, body) = status_and_body(&answered);
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("do not re-submit"), "{body}");
    assert_eq!(
        history.len(),
        2,
        "the correction is in force on the live node from the moment its record is chained"
    );

    refusing.store(false, std::sync::atomic::Ordering::SeqCst);
    append_the_next_record(&book).await;
    assert_eq!(
        replayed_amendments(&book).await.len(),
        1,
        "the retained record landed on the chain a restart rebuilds the history from"
    );
    assert!(
        matches!(
            amend_rate_history_effect(
                &history,
                Some(&a_journal_over(&book)),
                &a_priced_correction(5, json::json!(1.5)),
                ARRIVED + 1,
                &an_attribution(),
            )
            .await,
            Err(GovernanceError::Conflict)
        ),
        "a re-submission is refused: the correction is already applied"
    );
    assert_eq!(history.len(), 2);
}

#[tokio::test]
async fn a_commit_the_journal_retained_is_answered_not_yet_kept_and_lands() {
    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let book = a_book_whose_store_switches(&refusing).await;
    refusing.store(true, std::sync::atomic::Ordering::SeqCst);
    let body = json::to_vec(&json::json!({ "version": bound::RUNNING_RELEASE })).expect("json");
    let answer =
        bound::commit_upgrade_effect(&body, 1_700_000_000, "admin", Some(&a_journal_over(&book)))
            .await
            .expect("a commit the journal chained is answered, never refused as unrecorded");
    let text = String::from_utf8_lossy(&answer.body).into_owned();
    assert_eq!(answer.status, 503, "{text}");
    assert!(text.contains("do not re-submit"), "{text}");

    refusing.store(false, std::sync::atomic::Ordering::SeqCst);
    append_the_next_record(&book).await;
    let chain = { book.lock().unwrap().chain_at() };
    let records = chain
        .read()
        .await
        .expect("the native journal reads")
        .expect("the native journal verifies");
    let commits: Vec<_> = records
        .iter()
        .filter(|record| record.class == busbar_kernel_wal::RecordClass::Policy)
        .collect();
    assert_eq!(commits.len(), 1, "the retained commit landed on the chain");
    let mut commit = busbar_kernel_wal::BodyReader::new(&commits[0].body);
    assert_eq!(commit.text(), Some(bound::COMMIT_UPGRADE_RECORD_TAG));
    assert_eq!(commit.text(), Some(bound::RUNNING_RELEASE));
    assert_eq!(commit.num(), Some(1_700_000_000));
    assert_eq!(commit.text(), Some("admin"));
    assert!(commit.is_done(), "the exact original commit body survived");
}

#[tokio::test]
async fn a_keyed_commit_with_a_late_store_ack_seals_one_policy() {
    let slots = NativeJournalStore::new().await;
    let book = a_book_over_the_store(&slots).await;
    let journal = Arc::new(a_journal_over(&book));
    append_the_next_record(&book).await;
    journal
        .acked(journal.sealed_through())
        .await
        .expect("healthy journal");
    journal
        .admit()
        .await
        .expect("admitted before the store pends");
    let store = crate::root::real_store::admin_scoped().await;
    let replay_store: bound::ReplayStore = Arc::new(move || Some(Arc::clone(&store)));
    let mut request = a_request();
    request.edit_for_test(|draft| draft.method = "POST".into());
    request.edit_for_test(|draft| draft.path = "/api/v1/admin/commit-upgrade".into());
    request.edit_for_test(|draft| {
        draft.headers = vec![("idempotency-key".into(), "late-commit-ack".into())]
    });
    request.edit_for_test(|draft| {
        draft.body = json::to_vec(&json::json!({ "version": bound::RUNNING_RELEASE })).unwrap()
    });
    let cache = Arc::new(bound::ReplayCache::new());
    let admin = crate::root::kernel::new_kernel().admin_verb_token();
    let ask = async |cache: Arc<bound::ReplayCache>,
                     request: &AdminRequest,
                     journal: Option<Arc<AmendmentJournal>>| {
        let governance = CoreGovernance::new(
            Arc::new(RefusingDispatch),
            Arc::new(UnopenedLedger),
            None,
            KernelVerb::CommitUpgrade,
            request.clone(),
        )
        .amending(
            journal,
            AmendAttribution {
                principal: "admin".into(),
            },
        )
        .replaying(cache, Some(Arc::clone(&replay_store)));
        busbar_core_admin::governance::Governance::execute_new_verb(
            &governance,
            KernelVerb::CommitUpgrade,
            &admin,
            request.body(),
        )
        .await
        .expect("the production caller answers")
    };
    struct Unpause<'a>(&'a NativeJournalStore);
    impl Drop for Unpause<'_> {
        fn drop(&mut self) {
            self.0.pause(false);
        }
    }
    slots.pause(true);
    let release = Unpause(&slots);
    let first = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        ask(Arc::clone(&cache), &request, Some(Arc::clone(&journal))),
    )
    .await
    .expect("the commit answers while the Store is still paused");
    assert_eq!(
        first.status,
        503,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    assert!(String::from_utf8_lossy(&first.body).contains("do not re-submit"));
    assert!(slots.waiting() > 0, "the real Store future reached Pending");
    let sealed = journal.sealed_through();
    drop(release);
    journal
        .acked(sealed)
        .await
        .expect("the first receipt is now acknowledged");
    let mut replayed = first.clone();
    replayed
        .headers
        .push(("idempotent-replayed".to_string(), "true".to_string()));
    assert_eq!(
        ask(Arc::clone(&cache), &request, Some(Arc::clone(&journal))).await,
        replayed
    );
    request.edit_for_test(|draft| {
        draft.at += busbar_core_admin::idempotency::IDEMPOTENCY_TTL_SECS + 1
    });
    assert_eq!(
        ask(Arc::clone(&cache), &request, Some(Arc::clone(&journal))).await,
        replayed,
        "TTL cannot release the retained receipt"
    );
    assert_eq!(
        ask(
            Arc::new(bound::ReplayCache::new()),
            &request,
            Some(Arc::clone(&journal))
        )
        .await,
        replayed,
        "restart keeps the receipt"
    );
    assert_eq!(
        ask(Arc::new(bound::ReplayCache::new()), &request, None).await,
        replayed,
        "a sibling cannot replace the originating receipt"
    );
    assert_eq!(
        journal.sealed_through(),
        sealed,
        "reconciliation seals nothing"
    );
    let chain_at = {
        let book = book.lock().unwrap();
        book.chain_at()
    };
    let chain = chain_at.read().await.unwrap().unwrap();
    assert_eq!(
        chain
            .iter()
            .filter(|record| record.class == busbar_kernel_wal::RecordClass::Policy)
            .count(),
        1
    );
}

#[tokio::test]
async fn a_keyed_commit_refused_before_sealing_accepts_corrected_input() {
    let book = a_memory_book().await;
    let journal = a_journal_over(&book);
    let store = crate::root::real_store::admin_scoped().await;
    let replay_store: bound::ReplayStore = Arc::new(move || Some(Arc::clone(&store)));
    let cache = bound::ReplayCache::new();
    let mut request = a_request();
    request.edit_for_test(|draft| {
        draft.headers = vec![("idempotency-key".into(), "corrected-commit".into())]
    });
    request.edit_for_test(|draft| draft.body = br#"{"version":"not-this-binary"}"#.to_vec());
    let ask = async |request: &AdminRequest| {
        bound::replayable(
            &cache,
            Some(&replay_store),
            bound::ReplayScope {
                verb: KernelVerb::CommitUpgrade,
                actor: "admin",
            },
            request,
            request.body(),
            Some(&journal),
            bound::ReplayContext::None,
            || async {
                bound::commit_upgrade_effect(request.body(), request.at(), "admin", Some(&journal))
                    .await
            },
        )
        .await
        .expect("the write answers")
    };
    let before = journal.sealed_through();
    assert_eq!(ask(&request).await.status, 409);
    assert_eq!(
        journal.sealed_through(),
        before,
        "a definite refusal sealed nothing"
    );
    request.edit_for_test(|draft| {
        draft.body = json::to_vec(&json::json!({ "version": bound::RUNNING_RELEASE })).unwrap()
    });
    let accepted = ask(&request).await;
    assert_eq!(accepted.status, 200);
    let mut replayed = accepted.clone();
    replayed
        .headers
        .push(("idempotent-replayed".to_string(), "true".to_string()));
    assert_eq!(ask(&request).await, replayed);
    assert_eq!(journal.sealed_through(), before + 1);
}

#[tokio::test]
async fn route_refuses_a_unit_whose_grant_was_never_recorded() {
    let admin = crate::root::kernel::new_kernel().admin_verb_token();
    let binding = AdminBinding::new(Arc::new(AnsweringDispatch), operator_door());
    let mut request = a_request();
    request.edit_for_test(|draft| draft.method = "POST".to_string());
    request.edit_for_test(|draft| draft.path = "/api/v1/admin/chain-break".to_string());
    let mut walk = AdminWalk::new(request);
    decode(&mut walk).expect("the plane's table declares this operation");

    let outcome = route(&binding, None, &admin, &mut walk).await;
    assert_eq!(
        outcome,
        Err(ReasonCode::ScopeDenied),
        "a unit with no recorded grant reached the verb"
    );
}

#[tokio::test]
async fn a_keyed_write_retried_after_a_restart_replays_and_runs_nothing_again() {
    let store = crate::root::real_store::admin_scoped().await;
    let held = Arc::clone(&store);
    let replay_store: bound::ReplayStore = Arc::new(move || Some(Arc::clone(&held)));
    let request = AdminRequest::test_fixture(crate::root::units_admin::TestAdminRequest {
        method: "POST".to_string(),
        path: "/api/v1/admin/plane-records".to_string(),
        credential: None,
        headers: vec![("idempotency-key".to_string(), "restart-d3".to_string())],
        body: br#"{"record":1}"#.to_vec(),
        at: 1_700_000_000,
        unit: a_fresh_unit(),
    });
    let ran = std::sync::atomic::AtomicUsize::new(0);
    let effect = || async {
        let n = ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(bound::EffectAnswer::applied(AdminAnswer {
            status: 201,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: format!(r#"{{"run":{n}}}"#).into_bytes(),
        }))
    };
    let first = bound::replayable(
        &bound::ReplayCache::new(),
        Some(&replay_store),
        bound::ReplayScope {
            verb: KernelVerb::PlaneRecordWrite,
            actor: "operator",
        },
        &request,
        request.body(),
        None,
        bound::ReplayContext::None,
        effect,
    )
    .await
    .expect("the first write answers");

    let retried = bound::replayable(
        &bound::ReplayCache::new(),
        Some(&replay_store),
        bound::ReplayScope {
            verb: KernelVerb::PlaneRecordWrite,
            actor: "operator",
        },
        &request,
        request.body(),
        None,
        bound::ReplayContext::None,
        effect,
    )
    .await
    .expect("the retry answers");
    let mut marked = first.clone();
    marked
        .headers
        .push(("idempotent-replayed".to_string(), "true".to_string()));
    assert_eq!(
        retried, marked,
        "the retry answers the first answer's bytes, marked as replayed"
    );
    assert_eq!(
        ran.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the effect ran once across the restart"
    );
}

#[tokio::test]
async fn a_unit_this_root_did_not_compose_is_not_sealed_as_an_admin_read() {
    use tower::ServiceExt;

    let inner = axum::Router::new().fallback(axum::routing::any(|| async { "the surface" }));
    let book: Arc<std::sync::OnceLock<Arc<Mutex<crate::root::durability::Durability>>>> =
        Arc::new(std::sync::OnceLock::new());
    let kept = Arc::clone(&book);
    let mut units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(RefusingDispatch),
        operator_door(),
    )
    .await;
    let wrapped = mount(
        inner,
        busbar_kernel::teller::Kernel::new(),
        1024,
        std::sync::Arc::new(busbar_core_admin::keys::KeyReplayCache::new()),
        move |dispatch| {
            units.admin.dispatch = dispatch;
            let _ = kept.set(Arc::clone(&units.durability));
            units
        },
    );
    let book = Arc::clone(book.get().expect("the mount built its units"));
    let sealed = || {
        let mut held = Vec::new();
        NodeAudit::new(std::sync::Arc::clone(&book)).read(&mut |_, records| {
            held = records.map(<[_]>::to_vec).unwrap_or_default();
        });
        held
    };
    let get = |path: &str| {
        axum::http::Request::builder()
            .method("GET")
            .uri(path)
            .body(axum::body::Body::empty())
            .expect("the request builds")
    };
    let admin_read = busbar_kernel_audit::OpClassId::new(OP_UNRESOLVED_READ);

    for uncomposed in ["/v1/chat/completions", "/api/v1/admin/not-a-real-operation"] {
        let response = wrapped
            .clone()
            .oneshot(charged_http_for_test(get(uncomposed)).await)
            .await
            .expect("the router answers");
        let records = sealed();
        assert!(
            records.iter().all(|r| r.what.op_class != admin_read),
            "{uncomposed} was sealed as an administrative read: {records:?}"
        );
        assert!(
            records.is_empty(),
            "{uncomposed} is no admin unit and seals no admin record: {records:?}"
        );
        assert_eq!(
            response.status(),
            200,
            "{uncomposed} reached the surface below"
        );
    }

    let response = wrapped
        .oneshot(charged_http_for_test(get("/api/v1/admin/audit?limit=4")).await)
        .await
        .expect("the router answers");
    assert_eq!(response.status(), 200);
    let records = sealed();
    assert_eq!(records.len(), 1, "one declared admin unit, one record");
    assert_eq!(records[0].what.op_class, admin_read);
}

#[tokio::test]
async fn a_claimed_length_is_checked_against_the_bytes_not_trusted() {
    use tower::ServiceExt;

    let inner = axum::Router::new().fallback(axum::routing::any(|| async { "the surface" }));
    let mut units = crate::root::kernel::ProductionUnits::admin_only(
        Arc::new(RefusingDispatch),
        operator_door(),
    )
    .await;
    let wrapped = mount(
        inner,
        busbar_kernel::teller::Kernel::new(),
        4,
        std::sync::Arc::new(busbar_core_admin::keys::KeyReplayCache::new()),
        move |dispatch| {
            units.admin.dispatch = dispatch;
            units
        },
    );
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/admin/keys")
        .header(axum::http::header::CONTENT_LENGTH, "3")
        .body(axum::body::Body::from(b"0123456789".to_vec()))
        .expect("the request builds");
    let response = wrapped
        .oneshot(charged_http_for_test(request).await)
        .await
        .expect("the router answers");
    assert_eq!(
        response.status(),
        400,
        "a body longer than the cap is refused whatever length it declared"
    );
}

fn amendment_codec_fixture(version: u8, key_bytes: &[u8]) -> Vec<u8> {
    let mut body = busbar_kernel_wal::BodyWriter::new();
    body.text(&format!("busbar/rate-amendment/v{version}"));
    body.num(0);
    body.num(1);
    body.num(100);
    body.num(300);
    if version == 4 {
        body.bytes(key_bytes);
        body.bytes(&[7; 32]);
    }
    if version == 3 {
        body.num(17);
        body.bytes(&[7; 32]);
    }
    body.figure(9);
    body.num(1);
    body.text("model");
    body.text("input");
    if version >= 2 {
        body.num(1);
    }
    body.num(19);
    body.text("old-operator");
    body.bytes(&[8; 32]);
    body.text("admin");
    body.text("single");
    body.bytes(b"original payload");
    body.text("old-signature");
    body.finish()
}

#[test]
fn original_v1_and_keyed_v4_amendments_retain_their_exact_byte_formats() {
    for version in [1u8, 4] {
        let bytes = amendment_codec_fixture(version, &[0x4a; 20]);
        let record = amendment_from_body(&bytes).expect("the original durable format decodes");
        assert_eq!(amendment_body(&record).unwrap(), bytes);
        assert_eq!(
            record.version,
            if version == 1 {
                AmendmentVersion::V1
            } else {
                AmendmentVersion::V4
            }
        );
        match record.sealed_over {
            Some(crate::root::kernel::CorrectionBase::Key {
                key,
                rate_card_digest,
            }) => {
                assert_eq!(version, 4);
                assert_eq!(key.as_bytes(), &[0x4a; 20]);
                assert_eq!(rate_card_digest, [7; 32]);
            }
            None => assert_eq!(version, 1),
        }
    }
    // FORMATS2 (designer 1A-switch (b)): v1 and v4 are the tags of the two layouts a build
    // writes; no build reads a v2 or v3 record.
    for version in [2u8, 3] {
        assert!(
            amendment_from_body(&amendment_codec_fixture(version, &[0x4a; 20])).is_none(),
            "a v{version} amendment record has no read arm"
        );
    }
}

#[test]
fn amendment_key_lengths_trailing_bytes_and_version_base_mismatches_fail_closed() {
    for len in [0, 19, 21] {
        assert!(amendment_from_body(&amendment_codec_fixture(4, &vec![0x4a; len])).is_none());
    }
    for version in [1u8, 4] {
        let mut bytes = amendment_codec_fixture(version, &[0x4a; 20]);
        bytes.push(0);
        assert!(amendment_from_body(&bytes).is_none());
    }
    let mut record = amendment_from_body(&amendment_codec_fixture(4, &[0x4a; 20])).unwrap();
    record.version = AmendmentVersion::V1;
    assert!(
        amendment_body(&record).is_err(),
        "an unbased layout over a keyed base"
    );
    record.sealed_over = None;
    record.rates[0].2 = None;
    assert!(
        amendment_body(&record).is_err(),
        "the unbased layout cannot hold an unpriced cell"
    );
    record.version = AmendmentVersion::V4;
    assert!(
        amendment_body(&record).is_err(),
        "the keyed layout without its base"
    );
    record.version = AmendmentVersion::V1;
    record.rates[0].2 = Some(19);
    let encoded = amendment_body(&record).unwrap();
    assert_eq!(amendment_from_body(&encoded).unwrap(), record);
}

/// A current card (ROOT-TERM-CUT): no flat card and no flat fee; the llm plane's own card prices its
/// model `m`, and its own fees are `fee` per request and 2 per session.
#[cfg(test)]
fn a_plane_card_history(fee: i64) -> crate::root::kernel::RootHistory {
    use busbar_kernel_ledger::cost::representable_nano_rate as nanos;
    let history = crate::root::kernel::RootHistory::default();
    let card = busbar_kernel_ledger::cost::RateCard::from_config(
        Some([(
            "llm\u{1f}m",
            [
                (busbar_contract::test_units::UNIT_INPUT, nanos(2.0)),
                (busbar_contract::test_units::UNIT_OUTPUT, nanos(8.0)),
                (busbar_contract::test_units::UNIT_CACHE_READ, nanos(0.5)),
                (busbar_contract::test_units::UNIT_CACHE_WRITE, nanos(2.5)),
            ],
        )]),
        0,
    )
    .with_plane_fees([(
        "llm",
        busbar_kernel_ledger::cost::PlaneFees {
            per_request: fee,
            per_session: 2,
        },
    )]);
    history.apply(card, 1_000);
    history
}

#[cfg(test)]
fn a_plane_fee_correction(fee: i64, plane: Option<&str>) -> Vec<u8> {
    let mut body = json::json!({
        "effective_from": 0,
        "effective_until": 86_400_000,
        "per_request_fee": fee,
        "reason": "the llm plane's request fee was mis-keyed for March",
    });
    if let Some(plane) = plane {
        body["plane"] = json::json!(plane);
    }
    a_body(body)
}

/// RED (ROOT-TERM-CUT P6c): on a current card the request fee is the plane's own, so a correction
/// naming the plane moves the charge of a request inside its window by exactly the fee's delta and
/// nothing else: the rates, the plane's session fee and every charge outside the window are kept.
#[tokio::test]
async fn an_amendment_of_a_planes_fee_moves_a_windowed_charge_by_exactly_the_delta() {
    let history = a_plane_card_history(5);
    let (inside, outside) = (5_000, 100_000_000);
    let charge = |history: &crate::root::kernel::RootHistory, at: u64| {
        priced_at(history, "llm\u{1f}m", "input", 1_000, 1, at).expect("the plane's card prices")
    };
    assert_eq!(
        charge(&history, inside),
        2_000_000 + 50_000_000,
        "1000 input units at 2 micro each, and the plane's 5-cent request fee"
    );

    amend_through_a_journal(&history, &a_plane_fee_correction(7, Some("llm")), ARRIVED)
        .await
        .expect("the plane's fee correction applies");

    assert_eq!(
        charge(&history, inside),
        2_000_000 + 70_000_000,
        "inside the window the request fee is the corrected 7 cents: the charge moves by exactly \
         2 cents"
    );
    assert_eq!(
        charge(&history, outside),
        2_000_000 + 50_000_000,
        "outside the window the configured fee still prices"
    );
    let pinned = history.pin().expect("a history");
    let card = pinned
        .view()
        .entry_at(inside)
        .expect("a card prices the window")
        .rate_card()
        .clone();
    assert_eq!(
        card.plane_fee_rate_card("llm")
            .fee_of(busbar_kernel_ledger::cost::PER_SESSION),
        Some(2),
        "the plane's session fee is kept"
    );
    assert_eq!(card.fee(), 0, "no flat fee appears");
}

/// A fee correction must name a fee the card holds: on a current card a correction naming no plane
/// corrects nothing any request is charged, and a plane the card holds nothing for is no fee at
/// all; both are refused and append nothing, as is a `plane` with no fee to correct.
#[tokio::test]
async fn a_fee_correction_that_names_no_fee_the_card_holds_is_refused() {
    for (body, why) in [
        (
            a_plane_fee_correction(7, None),
            "no plane, and the card has no flat fee",
        ),
        (
            a_plane_fee_correction(7, Some("voice")),
            "a plane the card holds nothing for",
        ),
        (
            a_body(json::json!({
                "effective_from": 0,
                "effective_until": 86_400_000,
                "plane": "llm",
                "rates": [ { "lane": "llm\u{1f}m", "class": "input", "micro_per_unit": 1.0 } ],
                "reason": "the llm plane's request fee was mis-keyed for March",
            })),
            "a plane with no per_request_fee",
        ),
    ] {
        let history = a_plane_card_history(5);
        let refused = amend_through_a_journal(&history, &body, ARRIVED).await;
        assert!(
            matches!(refused, Err(GovernanceError::Validation)),
            "{why}: {refused:?}"
        );
        assert_eq!(
            history.len(),
            1,
            "{why}: a refused correction appends nothing"
        );
        assert_eq!(
            priced_at(&history, "llm\u{1f}m", "input", 1_000, 1, 5_000),
            Ok(2_000_000 + 50_000_000),
            "{why}: the charge is the configured one"
        );
    }
}

/// A rate row names a plane's lane qualified (`llm<SEP>m`): it corrects that plane's own cell.
#[tokio::test]
async fn a_rate_correction_of_a_plane_qualified_lane_prices() {
    let history = a_plane_card_history(5);
    let body = a_body(json::json!({
        "effective_from": 0,
        "effective_until": 86_400_000,
        "rates": [ { "lane": "llm\u{1f}m", "class": "input", "micro_per_unit": 1.0 } ],
        "reason": "vendor corrected the March price sheet",
    }));
    amend_through_a_journal(&history, &body, ARRIVED)
        .await
        .expect("the plane's cell correction applies");
    assert_eq!(
        priced_at(&history, "llm\u{1f}m", "input", 1_000, 1, 5_000),
        Ok(1_000_000 + 50_000_000),
        "the corrected rate and the plane's configured fee"
    );
    assert_eq!(
        priced_at(&history, "llm\u{1f}m", "output", 1_000, 0, 5_000),
        Ok(8_000_000),
        "the plane's other cell is kept"
    );
}

/// The plane whose fee is corrected is part of what the record seals; a correction naming none
/// seals exactly the payload it always did.
#[test]
fn the_canonical_amend_payload_signs_the_plane_it_names() {
    let with = json::parse_value(&a_plane_fee_correction(7, Some("llm"))).unwrap();
    let without = json::parse_value(&a_plane_fee_correction(7, None)).unwrap();
    let signed = String::from_utf8(canonical_amend_payload(with.as_object().unwrap())).unwrap();
    let flat = String::from_utf8(canonical_amend_payload(without.as_object().unwrap())).unwrap();
    assert!(signed.ends_with("plane=\"llm\"\n"), "{signed}");
    assert!(!flat.contains("plane="), "{flat}");
    assert_eq!(
        signed.strip_suffix("plane=\"llm\"\n"),
        Some(flat.as_str()),
        "naming the plane adds exactly that line"
    );
}

#[tokio::test]
async fn cancelled_client_keeps_its_restart_guard_until_the_operation_finishes() {
    let unit = a_fresh_unit();
    let client = Arc::new(ExitPath { unit });
    let operation = Arc::clone(&client);
    drop(client);
    busbar_core_admin::restart::UnitDrain::of_unit(unit)
        .scoping(async {
            busbar_core_admin::restart::begin_drain();
        })
        .await;
    drop(operation);
    assert!(!busbar_core_admin::restart::UnitDrain::of_unit(unit).release());
}

// AMENDSUM: the admin verb judges an amendment's cells by the rule the amendment applies (a sum
// it names expands through the base entry's recorded members, else the installed sums), so a
// retry is recognised whatever it names, and a name that is no unit of the lane is refused.

/// Declare `plane`'s sum `widget_points` of `[widgets, gadgets]` (once per plane per process).
fn amendsum_install(plane: &str) {
    busbar_kernel::governance::units::install_unit_sums(vec![
        busbar_kernel::governance::units::UnitSum {
            name: "widget_points".into(),
            plane: plane.into(),
            fallback: false,
            classes: vec![Box::<str>::from("widgets"), Box::<str>::from("gadgets")]
                .into_boxed_slice(),
        },
    ])
    .expect("the plane's sum installs");
}

/// A store-kept history whose opening entry prices `plane`'s sum `widget_points` at 7 on lane `m`.
async fn amendsum_history(plane: &str) -> crate::root::kernel::RootHistory {
    use busbar_kernel::config::{rate_card::RateCardFields, RateEntryCfg};
    let core = crate::root::real_store::core().await;
    let history = crate::root::kernel::RootHistory::default();
    history.keep_in_store(Arc::clone(&core), 7).unwrap();
    let card = RateCardFields {
        plane_rate_cards: std::collections::BTreeMap::from([(
            plane.to_string(),
            std::collections::BTreeMap::from([(
                "m".to_string(),
                RateEntryCfg::of([("widget_points", 7)]),
            )]),
        )]),
        ..RateCardFields::default()
    };
    history.rate_card_applied(&card, "fixture boot");
    history.boot_in_store(None).await.unwrap();
    history
        .rate_card_store()
        .unwrap()
        .stop_background()
        .await
        .unwrap();
    history
}

/// A correction of `[0, 86_400_000)` setting each `(class, micro_per_unit)` on `plane`'s lane `m`.
fn amendsum_body(plane: &str, rates: &[(&str, f64)]) -> Vec<u8> {
    let rows: Vec<String> = rates
        .iter()
        .map(|(class, micro)| {
            format!(r#"{{"lane":"{plane}\u001fm","class":"{class}","micro_per_unit":{micro}}}"#)
        })
        .collect();
    format!(
        r#"{{"effective_from":0,"effective_until":86400000,"rates":[{}],"reason":"vendor corrected the widget price sheet"}}"#,
        rows.join(",")
    )
    .into_bytes()
}

/// The entries the history's store keeps.
fn amendsum_stored(history: &crate::root::kernel::RootHistory) -> usize {
    history
        .rate_card_store()
        .expect("the history is kept in the store")
        .entries()
        .len()
}

/// A retried correction naming a sum, one of its members, or both is recognised as applied and
/// appends nothing. Base: the member shape was recognised (the amended card prices the member by
/// name), but a correction naming the sum never was: the judgment looked the sum's name up as a
/// class of the class-priced card, found nothing, and the retry appended a second amendment.
#[tokio::test]
async fn a_retried_correction_of_a_sum_or_its_member_is_recognised_and_appends_nothing() {
    const PLANE: &str = "amendsum_retry";
    amendsum_install(PLANE);
    let shapes: [&[(&str, f64)]; 3] = [
        &[("widget_points", 0.013)],
        &[("widgets", 0.011)],
        &[("widget_points", 0.013), ("widgets", 0.011)],
    ];
    for rates in shapes {
        let history = amendsum_history(PLANE).await;
        let body = amendsum_body(PLANE, rates);
        amend_rate_history_effect(&history, None, &body, ARRIVED, &an_attribution())
            .await
            .unwrap_or_else(|refused| panic!("{rates:?}: the correction applies: {refused:?}"));
        let applied = amendsum_stored(&history);
        let retried =
            amend_rate_history_effect(&history, None, &body, ARRIVED + 1, &an_attribution()).await;
        assert!(
            matches!(retried, Err(GovernanceError::Conflict)),
            "{rates:?}: the retry is recognised as applied: {retried:?}"
        );
        assert_eq!(
            amendsum_stored(&history),
            applied,
            "{rates:?}: a retry appends nothing"
        );
    }
}

/// A cell naming a unit that is neither a class the base entry names on the lane, nor a billable
/// class the lane's plane declares, nor a sum it declares is refused (as a configured rate card
/// naming an undeclared unit is): it would price a name no usage is ledgered under. Base: no check
/// existed; the correction applied, writing a price under `sprongs`.
#[tokio::test]
async fn a_correction_naming_no_class_or_sum_of_the_lane_is_refused_and_appends_nothing() {
    const PLANE: &str = "amendsum_unknown";
    amendsum_install(PLANE);
    let history = amendsum_history(PLANE).await;
    let before = amendsum_stored(&history);
    let refused = amend_rate_history_effect(
        &history,
        None,
        &amendsum_body(PLANE, &[("sprongs", 0.013)]),
        ARRIVED,
        &an_attribution(),
    )
    .await;
    assert!(
        matches!(refused, Err(GovernanceError::Validation)),
        "{refused:?}"
    );
    assert_eq!(
        amendsum_stored(&history),
        before,
        "a refusal appends nothing"
    );
    amend_rate_history_effect(
        &history,
        None,
        &amendsum_body(PLANE, &[("widgets", 0.011)]),
        ARRIVED,
        &an_attribution(),
    )
    .await
    .expect("a class the entry prices through its sum is a unit of the lane");
}

/// `rows` rate rows, each its own lane so none repeats a (lane, class) cell.
#[cfg(test)]
fn distinct_rate_rows(rows: usize) -> Vec<String> {
    (0..rows)
        .map(|n| format!(r#"{{"lane":"lane{n}","class":"input","micro_per_unit":1.0}}"#))
        .collect()
}

/// MAX_AMEND_RATES is 1024: a correction naming exactly 1024 rate rows is accepted; 1025 rows are
/// refused (validation) and nothing is appended or recorded.
#[tokio::test]
async fn max_amend_rates_admits_1024_rows_and_refuses_1025() {
    assert_eq!(MAX_AMEND_RATES, 1024);
    let history = a_seeded_history();
    let rows = distinct_rate_rows(1024);
    let (result, records) = amend_at(&history, &a_rates_correction(&rows), ARRIVED * 1_000).await;
    assert!(
        result.is_ok(),
        "1024 distinct rows is at the cap and must be accepted: {result:?}"
    );
    assert_eq!(
        (history.len(), records),
        (2, 1),
        "the correction was applied"
    );

    let history = a_seeded_history();
    let rows = distinct_rate_rows(1025);
    let (result, records) = amend_at(&history, &a_rates_correction(&rows), ARRIVED * 1_000).await;
    assert!(
        matches!(result, Err(GovernanceError::Validation)),
        "1025 rows is past the cap and must be refused: {result:?}"
    );
    assert_eq!(history.len(), 1, "nothing appended");
    assert_eq!(records, 0, "nothing recorded in the journal");
}

/// LIM-MAX_AMEND_RATES: a correction naming exactly MAX_AMEND_RATES distinct rate rows is accepted
/// and applied.
#[tokio::test]
async fn lim_max_amend_rates_at_limit_accepted() {
    let history = a_seeded_history();
    let rows = distinct_rate_rows(MAX_AMEND_RATES);
    let (result, records) = amend_at(&history, &a_rates_correction(&rows), ARRIVED * 1_000).await;
    assert!(
        result.is_ok(),
        "MAX_AMEND_RATES distinct rows is at the cap and must be accepted: {result:?}"
    );
    assert_eq!(
        (history.len(), records),
        (2, 1),
        "the correction was applied"
    );
}

/// LIM-MAX_AMEND_RATES: MAX_AMEND_RATES + 1 distinct rate rows (no duplicate cell, so only the cap
/// can refuse) is refused as a validation error and nothing is appended or recorded.
#[tokio::test]
async fn lim_max_amend_rates_over_limit_refused() {
    let history = a_seeded_history();
    let rows = distinct_rate_rows(MAX_AMEND_RATES + 1);
    let (result, records) = amend_at(&history, &a_rates_correction(&rows), ARRIVED * 1_000).await;
    assert!(
        matches!(result, Err(GovernanceError::Validation)),
        "MAX_AMEND_RATES + 1 rows is past the cap and must be refused: {result:?}"
    );
    assert_eq!(history.len(), 1, "nothing appended");
    assert_eq!(records, 0, "nothing recorded in the journal");
}

/// BUSBAR-4010 on the native admin unit's own paths: a principal refused for scope is audited once
/// per rate window (`admin.forbidden`), and every later refusal in that window logs BUSBAR-4010 at
/// debug, as the kernel router's pass-through refusals do (busbar-kernel auth/mod.rs).
#[test]
fn a_repeated_native_scope_refusal_logs_busbar_4010_at_debug() {
    #[derive(Clone, Default)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let binding = AdminBinding::new(
        Arc::new(AnsweringDispatch),
        a_door_answering(listed_door(&["post_keys"], Scope::Full)),
    );
    let mut walk = AdminWalk::new(a_request());
    decode(&mut walk).expect("the plane's table declares this operation");
    let bindings = crate::root::auth_bindings::AuthBindings::without_directory();
    {
        let mut future = std::pin::pin!(authenticate(&binding, &bindings, &mut walk));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let std::task::Poll::Ready(answer) = std::future::Future::poll(future.as_mut(), &mut cx)
        else {
            panic!("this fixture is a ready door")
        };
        answer.expect("the listed door identifies its principal");
    }
    assert_eq!(
        approve(&walk),
        Err(ReasonCode::ScopeDenied),
        "a read the allow list does not name is refused for scope"
    );
    let captured = Captured::default();
    let writer = captured.clone();
    let capture = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish(),
    );
    tracing::callsite::rebuild_interest_cache();
    for _ in 0..3 {
        record_forbidden(&binding, &walk);
    }
    drop(capture);
    let logged = String::from_utf8_lossy(
        &captured
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
    .into_owned();
    assert_eq!(
        logged.matches("BUSBAR-4010").count(),
        2,
        "the first refusal is the window's audit row; the two after it log BUSBAR-4010:\n{logged}"
    );
}

/// A ledger whose counts hold its identity: no row refused.
struct CleanLedger;

#[async_trait::async_trait]
impl LedgerView for CleanLedger {
    async fn priced(&self) -> Result<crate::root::units_admin::PricedLedger, String> {
        Ok(crate::root::units_admin::PricedLedger {
            rows: Vec::new(),
            refused: Vec::new(),
        })
    }
}

/// `GET /api/v1/admin/verify`'s answer over `audit` and a clean ledger: (ok, findings).
async fn verified(audit: &crate::root::units_admin::NodeAudit) -> (bool, Vec<String>) {
    let answer = crate::root::units_admin::bound::verify_effect(&CleanLedger, Some(audit), None)
        .await
        .expect("verify answers");
    let body: json::Value = json::parse_value(&answer.body).expect("valid JSON");
    let findings = body["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(json::Value::as_str)
        .map(str::to_owned)
        .collect();
    (body["ok"].as_bool().expect("ok"), findings)
}

/// PROM-18c3143b3e2caa70, the clauses verify computes today (checkpoint hashes as the stored chain's
/// links, node sequence): a node's stored audit journal that verifies clean is `ok` with no
/// finding; a stored record whose bytes were altered, and a stored record removed (a node-sequence
/// gap), are each reported through the admin verify effect as a `stored chain:` finding naming the
/// node, and the answer is not `ok`.
#[tokio::test]
async fn verify_reports_a_tampered_or_missing_stored_audit_record() {
    use crate::root::durability::tests::{bind, seal, NativeFixture};
    for tamper in ["altered", "removed"] {
        let fixture = NativeFixture::new(7).await;
        let mut book = fixture.book().await;
        bind(&mut book, &fixture).await;
        let book = std::sync::Arc::new(std::sync::Mutex::new(book));
        for unit in 1..=4 {
            seal(&book, unit).await;
        }
        let audit = crate::root::units_admin::NodeAudit::new(std::sync::Arc::clone(&book));
        let (ok, findings) = verified(&audit).await;
        assert!(
            ok && findings.is_empty(),
            "a clean journal verifies: {findings:?}"
        );

        match tamper {
            "altered" => fixture.corrupt_original(2).await,
            _ => fixture.delete_original(2).await,
        }
        let (ok, findings) = verified(&audit).await;
        assert!(
            findings
                .iter()
                .any(|finding| finding.starts_with("stored chain: node 7:")),
            "a stored record {tamper} is a stored-chain finding naming node 7: {findings:?}"
        );
        assert!(
            !ok,
            "a journal with a record {tamper} does not verify: {findings:?}"
        );
    }
}

/// An audit view whose verify checks each report exactly the findings it was handed.
#[derive(Default)]
struct VerifyChecks {
    restart: Vec<String>,
    retained: Vec<String>,
    stored: Vec<String>,
}

#[async_trait::async_trait]
impl AuditView for VerifyChecks {
    fn read(
        &self,
        _take: &mut dyn FnMut(
            &busbar_kernel_audit::AuditChain,
            Option<&[busbar_kernel_audit::AuditRecord]>,
        ),
    ) {
    }

    fn keys(&self) -> busbar_kernel_audit::AuditKeySet {
        busbar_kernel_audit::AuditKeySet::new()
    }

    fn restart_findings(&self) -> Vec<String> {
        self.restart.clone()
    }

    fn retained_audit_findings(&self) -> Vec<String> {
        self.retained.clone()
    }

    async fn stored_chain_findings(&self) -> Vec<String> {
        self.stored.clone()
    }
}

/// MAIN ruling 13 (docs/admin-api.md `verify` row): `ok` means exactly the checks the page lists.
/// It is true only when the counts price under the rate card (`identity_holds`), journal records
/// verify at restart, and the retained and stored audit chains keep their links, sequence and
/// signatures; each of those failing alone makes it false and is named in `findings`. The four
/// members documented as not applicable (`checkpoints`, `since`, `book_verified`,
/// `discrepancies`) are always 0, null, false and 0, and never decide `ok`. (The amendment chain
/// leg is pinned by durability_amend's `tamper` phase.)
#[tokio::test]
async fn verify_ok_is_exactly_the_documented_checks() {
    async fn verified(ledger: &dyn LedgerView, audit: &VerifyChecks) -> json::Value {
        let answer = crate::root::units_admin::bound::verify_effect(ledger, Some(audit), None)
            .await
            .expect("verify answers");
        json::parse_value(&answer.body).expect("valid JSON")
    }
    fn findings(body: &json::Value) -> Vec<String> {
        body["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .filter_map(json::Value::as_str)
            .map(str::to_owned)
            .collect()
    }
    fn not_applicable(body: &json::Value) {
        assert_eq!(body["checkpoints"], json::json!(0), "{body}");
        assert!(body["since"].is_null(), "{body}");
        assert_eq!(body["book_verified"], false, "{body}");
        assert_eq!(body["discrepancies"], json::json!(0), "{body}");
    }
    let lines = |found: &[&str]| found.iter().map(|f| (*f).to_owned()).collect::<Vec<_>>();

    let clean = verified(&CleanLedger, &VerifyChecks::default()).await;
    assert_eq!(clean["ok"], true, "every documented check passes: {clean}");
    assert_eq!(clean["identity_holds"], true, "{clean}");
    assert!(findings(&clean).is_empty(), "{clean}");
    not_applicable(&clean);

    for (checks, named) in [
        (
            VerifyChecks {
                restart: lines(&["the journal does not verify"]),
                ..VerifyChecks::default()
            },
            "restart: ",
        ),
        (
            VerifyChecks {
                retained: lines(&["a link is broken"]),
                ..VerifyChecks::default()
            },
            "audit chain: ",
        ),
        (
            VerifyChecks {
                stored: lines(&["node 7 skips a sequence number"]),
                ..VerifyChecks::default()
            },
            "stored chain: ",
        ),
    ] {
        let failed = verified(&CleanLedger, &checks).await;
        assert_eq!(failed["ok"], false, "{named}failing alone: {failed}");
        assert_eq!(failed["identity_holds"], true, "{failed}");
        let found = findings(&failed);
        assert!(
            found.len() == 1 && found[0].starts_with(named),
            "the one failed check is named: {failed}"
        );
        not_applicable(&failed);
    }

    let unpriced = verified(&SeededLedger, &VerifyChecks::default()).await;
    assert_eq!(
        unpriced["ok"], false,
        "a count the rate card refuses fails verify: {unpriced}"
    );
    assert_eq!(unpriced["identity_holds"], false, "{unpriced}");
    let found = findings(&unpriced);
    assert!(
        found.len() == 1 && found[0].starts_with("refused counts: "),
        "{unpriced}"
    );
    not_applicable(&unpriced);
}
