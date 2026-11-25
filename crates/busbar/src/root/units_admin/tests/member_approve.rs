// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `POST /api/v1/admin/{term}/{name}/approve`, END TO END over the mounted admin chain (PROOF-076):
//! no credential and a wrong credential are refused before any trust code runs; a read-only
//! credential is refused (approving needs the operator); the operator approves the item a plane
//! sighted at a member, at the fingerprint the sighting reported, and nothing else; every request
//! leaves exactly one audit row. The term, member and item words are planted: core names none.

use busbar_contract::json::JsonValueTrait as _;
use std::sync::Arc;

/// The member the planted plane instance `xyz` (written under its root term `xyz`) registers, and
/// the item fingerprint its sighting reported.
const INSTANCE: &str = "xyz";
const MEMBER: &str = "billing";
const FINGERPRINT: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const CHANGED: &str = "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752";
/// The item as the book holds its sighting (IF §12.10 `sha256:<hex>`, the plane's SIGHT): what the
/// sighting reports as [`FINGERPRINT`].
const SIGHTED: &str = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

const THE_OPERATORS_CREDENTIAL: &str = "member-approve-operator-token";
const A_READERS_CREDENTIAL: &str = "member-approve-reader-token";
/// Principals of this file's own, so the audit rows it counts are its own.
const THE_OPERATOR: &str = "member-approve-operator";
const A_READER: &str = "member-approve-reader";

/// The item word the planted plane sights the member under.
const ITEM: &str = "doc";

const PATH: &str = "/api/v1/admin/xyz/billing/approve";

struct ADirectoryThatMintedIt;

impl busbar_kernel_identity::RevocationView for ADirectoryThatMintedIt {
    fn is_revoked(&self, _credential: &str) -> bool {
        false
    }
}

fn a_door() -> crate::root::units_admin::AdminDoorFn {
    use busbar_contract::auth::Principal;
    use busbar_contract::authz::{Grants, Scope};
    use busbar_kernel::auth::AdminDoor;
    crate::root::units_admin::door_of(|credential| match credential {
        Some(THE_OPERATORS_CREDENTIAL) => {
            AdminDoor::Identified(Principal::from_id(THE_OPERATOR), Grants::of(Scope::Full))
        }
        Some(A_READERS_CREDENTIAL) => {
            AdminDoor::Identified(Principal::from_id(A_READER), Grants::of(Scope::ReadOnly))
        }
        _ => AdminDoor::Denied,
    })
}

/// A bound-custody kernel admitting the member `billing` at the planted instance `xyz`, its item
/// sighted at [`FINGERPRINT`] the way a plane sights it (the member and its `doc` item).
async fn a_kernel_that_sighted_the_item() -> Arc<busbar_kernel::host_services::KernelServices> {
    a_kernel_that_sighted(&[MEMBER]).await
}

/// [`a_kernel_that_sighted_the_item`] for each of `members`: every member admitted at `xyz`, its
/// `doc` item sighted at the one [`FINGERPRINT`].
async fn a_kernel_that_sighted(
    members: &[&str],
) -> Arc<busbar_kernel::host_services::KernelServices> {
    use busbar_contract::services::{Caller, Ran};
    use busbar_kernel::host_services::InstanceFacts;
    use busbar_kernel::trust::reverify::Policy;
    use busbar_kernel::trust::section::TrustEntry;
    let kernel = Arc::new(crate::root::units_admin::bound::bound_tests::bound_kernel().await);
    kernel
        .admit(
            &INSTANCE.into(),
            InstanceFacts {
                trust: members
                    .iter()
                    .map(|member| {
                        (
                            member.to_string(),
                            TrustEntry {
                                pin: None,
                                policy: Policy {
                                    ttl_ms: 0,
                                    recovery_backoff_ms: 0,
                                },
                                approved: Default::default(),
                            },
                        )
                    })
                    .collect(),
                ..InstanceFacts::default()
            },
        )
        .await
        .expect("admitted");
    let caller = Caller::for_test(
        Arc::from(INSTANCE),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    for member in members {
        let (sent, settled) = tokio::sync::oneshot::channel();
        if let Ran::Later = kernel.trust_sight(
            &caller,
            member,
            SIGHTED,
            Box::new(move |stored| {
                let _ = sent.send(stored);
            }),
        ) {
            settled.await.expect("the member's sighting settles");
        }
        let (sent, settled) = tokio::sync::oneshot::channel();
        if let Ran::Later = kernel.trust_sight_item(
            &caller,
            member,
            ITEM,
            SIGHTED,
            Box::new(move |stored| {
                let _ = sent.send(stored);
            }),
        ) {
            settled.await.expect("the item's sighting settles");
        }
    }
    kernel
}

/// The admin units mounted behind [`a_door`] with `trust` as the serving kernel's trust book, over a
/// surface that serves nothing of its own: every answer this file reads is the units' own.
async fn a_node(trust: Arc<busbar_kernel::host_services::KernelServices>) -> axum::Router {
    crate::dist_root_install::install();
    busbar_core_admin::install();
    busbar_kernel::audit::auditlog::ensure_global_audit_stream_registered().await;
    let bare = axum::Router::new().fallback(axum::routing::any(|| async {
        axum::http::StatusCode::NOT_FOUND
    }));
    let fixture = crate::root::durability::tests::NativeFixture::new(7).await;
    let held = Arc::new(std::sync::Mutex::new(fixture.book().await));
    crate::root::units_admin::mount(
        bare,
        crate::root::kernel::new_kernel(),
        1 << 20,
        std::sync::Arc::new(busbar_core_admin::keys::KeyReplayCache::new()),
        move |dispatch| {
            let mut units = crate::root::kernel::ProductionUnits::admin_only_sharing(
                dispatch,
                a_door(),
                held,
                None,
            )
            .with_auth_bindings(crate::root::auth_bindings::AuthBindings::new(Arc::new(
                ADirectoryThatMintedIt,
            )));
            units.admin.trust = Some(trust);
            units
        },
    )
}

async fn send(
    router: &axum::Router,
    method: &str,
    path: &str,
    body: &str,
    credential: Option<&str>,
) -> (u16, busbar_contract::json::Value) {
    send_keyed(router, method, path, body, credential, None).await
}

/// [`send`] carrying `Idempotency-Key: key` when `key` is given.
async fn send_keyed(
    router: &axum::Router,
    method: &str,
    path: &str,
    body: &str,
    credential: Option<&str>,
    key: Option<&str>,
) -> (u16, busbar_contract::json::Value) {
    use tower::ServiceExt;
    let mut request = axum::http::Request::builder().method(method).uri(path);
    if let Some(credential) = credential {
        request = request.header(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {credential}"),
        );
    }
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    let request = request
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .expect("the request builds");
    let response = router
        .clone()
        .oneshot(crate::root::units_admin::charged_http_for_test(request).await)
        .await
        .expect("the mounted router answers");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the answer's body is readable");
    let body = busbar_contract::json::parse_value(&bytes)
        .unwrap_or_else(|_| busbar_contract::json::Value::from(String::from_utf8_lossy(&bytes)));
    (status, body)
}

fn approving(fingerprint: &str) -> String {
    format!(r#"{{"fingerprint":"{fingerprint}"}}"#)
}

/// The `(action, outcome)` audit rows `principal` holds for the two actions a member approval may
/// write (the kernel's typed `trust_approve` and the route's own `member_approve`), newest first.
async fn rows_of(principal: &str) -> Vec<(String, String)> {
    busbar_kernel::audit::auditlog::flush_pending()
        .await
        .expect("the audit rows settle");
    busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES, None, None)
        .into_iter()
        .filter(|row| {
            row.principal == principal
                && matches!(row.action.as_str(), "member_approve" | "trust_approve")
        })
        .map(|row| (row.action, row.outcome))
        .collect()
}

fn the_item_is_served(kernel: &busbar_kernel::host_services::KernelServices) -> bool {
    the_item_of_is_served(kernel, MEMBER)
}

/// Whether `member`'s `doc` item serves at [`SIGHTED`].
fn the_item_of_is_served(
    kernel: &busbar_kernel::host_services::KernelServices,
    member: &str,
) -> bool {
    kernel
        .trust_judge(
            INSTANCE,
            &busbar_kernel::trust::book::TrustFacts {
                counterparty: member,
                item: Some(ITEM),
                digest: Some(SIGHTED),
            },
        )
        .is_ok()
}

#[tokio::test]
async fn member_approve_refuses_no_token_and_a_wrong_token() {
    let _one = crate::root::PUBLISHING.lock().await;
    let kernel = a_kernel_that_sighted_the_item().await;
    let node = a_node(Arc::clone(&kernel)).await;
    let before = kernel.trust_rows();
    for credential in [None, Some("not-a-credential-this-node-minted")] {
        let (status, body) = send(&node, "POST", PATH, &approving(FINGERPRINT), credential).await;
        assert_eq!(status, 401, "{credential:?} is refused: {body:?}");
        assert_eq!(
            kernel.trust_rows(),
            before,
            "{credential:?}: nothing changes"
        );
        assert!(
            !the_item_is_served(&kernel),
            "{credential:?}: nothing approved"
        );
    }
}

#[tokio::test]
async fn member_approve_needs_the_operator() {
    let _one = crate::root::PUBLISHING.lock().await;
    let kernel = a_kernel_that_sighted_the_item().await;
    let node = a_node(Arc::clone(&kernel)).await;
    let before = kernel.trust_rows();
    let rows_before = rows_of(A_READER).await;
    let (status, body) = send(
        &node,
        "POST",
        PATH,
        &approving(FINGERPRINT),
        Some(A_READERS_CREDENTIAL),
    )
    .await;
    assert_eq!(
        status, 403,
        "a read-only credential may not approve: {body:?}"
    );
    assert_eq!(kernel.trust_rows(), before, "nothing changes");
    assert!(!the_item_is_served(&kernel), "nothing approved");
    let rows = rows_of(A_READER).await;
    assert_eq!(
        rows.len() - rows_before.len(),
        1,
        "the refusal is one audit row: {rows:?}"
    );
    assert_eq!(
        rows[0],
        ("trust_approve".to_string(), "rejected".to_string())
    );
}

#[tokio::test]
async fn member_approve_locks_the_item_at_the_reviewed_fingerprint_with_one_audit_row() {
    let _one = crate::root::PUBLISHING.lock().await;
    let kernel = a_kernel_that_sighted_the_item().await;
    let node = a_node(Arc::clone(&kernel)).await;
    let op = Some(THE_OPERATORS_CREDENTIAL);
    assert!(
        !the_item_is_served(&kernel),
        "a sighted item serves only once approved"
    );

    // Refused before the trust book: one route row each, nothing decided.
    let rows_before = rows_of(THE_OPERATOR).await;
    for (path, body, status) in [
        (PATH, "not json".to_string(), 400),
        (PATH, r#"{"fingerprint":"abc"}"#.to_string(), 400),
        (
            PATH,
            format!(r#"{{"fingerprint":"{FINGERPRINT}","force":true}}"#),
            400,
        ),
        (
            "/api/v1/admin/xyz/stranger/approve",
            approving(FINGERPRINT),
            404,
        ),
        // The same member name under a term no instance of this plane is written under.
        (
            "/api/v1/admin/qrs/billing/approve",
            approving(FINGERPRINT),
            404,
        ),
    ] {
        let (got, answer) = send(&node, "POST", path, &body, op).await;
        assert_eq!(got, status, "{path} {body}: {answer:?}");
        assert!(!the_item_is_served(&kernel), "{body}: nothing approved");
    }
    let rows = rows_of(THE_OPERATOR).await;
    assert_eq!(
        rows.len() - rows_before.len(),
        5,
        "one row per refusal: {rows:?}"
    );
    assert!(
        rows[..5]
            .iter()
            .all(|(action, outcome)| action == "trust_approve" && outcome == "rejected"),
        "{rows:?}"
    );

    // A fingerprint other than the item's current one is stale: the trust book refuses it.
    let rows_before = rows_of(THE_OPERATOR).await;
    let (status, answer) = send(&node, "POST", PATH, &approving(CHANGED), op).await;
    assert_eq!(status, 409, "a stale review is refused: {answer:?}");
    assert!(
        !the_item_is_served(&kernel),
        "a stale review approves nothing"
    );
    let rows = rows_of(THE_OPERATOR).await;
    assert_eq!(rows.len() - rows_before.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0],
        ("trust_approve".to_string(), "rejected".to_string())
    );

    // The reviewed fingerprint: the item is approved there, and only the kernel's row is written.
    let rows_before = rows_of(THE_OPERATOR).await;
    let (status, answer) = send(&node, "POST", PATH, &approving(FINGERPRINT), op).await;
    assert_eq!(status, 200, "{answer:?}");
    assert_eq!(answer["member"].as_str(), Some(MEMBER));
    assert_eq!(answer["key"].as_str(), Some("xyz/billing/doc"));
    assert_eq!(answer["fingerprint"].as_str(), Some(FINGERPRINT));
    assert_eq!(answer["state"].as_str(), Some("approved"));
    assert!(the_item_is_served(&kernel), "the approved item serves");
    let rows = rows_of(THE_OPERATOR).await;
    assert_eq!(
        rows.len() - rows_before.len(),
        1,
        "exactly one audit row: {rows:?}"
    );
    assert_eq!(
        rows[0],
        ("trust_approve".to_string(), "applied".to_string())
    );
    assert!(
        kernel
            .trust_rows()
            .iter()
            .filter(|row| row.key() != "xyz/billing/doc")
            .all(|row| row.approved.is_none()),
        "only the item was approved"
    );
}

/// CHAIN-REOPEN-IDEMPOTENCY c1 (2A-sec, 25 Nov 10:25): the path `/{term}/{name}/approve` names the
/// member, so an `Idempotency-Key` binds it with the body. The same key and the same body sent for
/// another member is a different request: refused `idempotency_mismatch` (409), as other bytes
/// under a used key are, and that member is not approved. It is never the first member's answer,
/// which would report an approval of `billing` while `payroll` stays unapproved. A retry of the
/// first request is still its first answer, and member approval keeps its own replay name, apart
/// from `/trust/approve`'s.
#[tokio::test]
async fn a_member_approve_key_reused_for_another_member_is_a_mismatch_never_the_first_answer() {
    const OTHER: &str = "payroll";
    let _one = crate::root::PUBLISHING.lock().await;
    assert_ne!(
        busbar_core_admin::verb::verb_name(busbar_core_admin::verb::KernelVerb::MemberApprove),
        busbar_core_admin::verb::verb_name(busbar_core_admin::verb::KernelVerb::TrustApprove),
        "a member approval replays under its own name, not trust_approve's"
    );
    let kernel = a_kernel_that_sighted(&[MEMBER, OTHER]).await;
    let node = a_node(Arc::clone(&kernel)).await;
    let op = Some(THE_OPERATORS_CREDENTIAL);
    let other_path = format!("/api/v1/admin/{INSTANCE}/{OTHER}/approve");
    let body = approving(FINGERPRINT);

    let (status, first) = send_keyed(&node, "POST", PATH, &body, op, Some("approve-once")).await;
    assert_eq!(status, 200, "{first:?}");
    assert_eq!(first["member"].as_str(), Some(MEMBER));
    assert!(
        the_item_of_is_served(&kernel, MEMBER),
        "billing is approved"
    );
    assert!(!the_item_of_is_served(&kernel, OTHER), "payroll is not");

    let (status, again) = send_keyed(&node, "POST", PATH, &body, op, Some("approve-once")).await;
    assert_eq!(status, 200, "a retry: the first status: {again:?}");
    assert_eq!(again, first, "a retry: the first answer");

    let rows_before = kernel.trust_rows();
    let (status, other) =
        send_keyed(&node, "POST", &other_path, &body, op, Some("approve-once")).await;
    assert_ne!(
        other["member"].as_str(),
        Some(MEMBER),
        "another member is never answered billing's approval: {other:?}"
    );
    assert_eq!(status, 409, "{other:?}");
    assert!(
        format!("{other:?}").contains("idempotency_mismatch"),
        "{other:?}"
    );
    assert!(
        !the_item_of_is_served(&kernel, OTHER),
        "a refused request approves nothing"
    );
    assert_eq!(kernel.trust_rows(), rows_before, "nothing changes");

    let (status, fresh) = send_keyed(
        &node,
        "POST",
        &other_path,
        &body,
        op,
        Some("approve-payroll"),
    )
    .await;
    assert_eq!(status, 200, "a new key is a new approval: {fresh:?}");
    assert_eq!(fresh["member"].as_str(), Some(OTHER));
    assert!(the_item_of_is_served(&kernel, OTHER), "payroll is approved");
}
