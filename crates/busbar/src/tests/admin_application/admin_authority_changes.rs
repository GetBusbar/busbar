// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PERF-ADMISSION-LOCK condition 1: every way the admin API changes a principal's authority is seen
//! by the very next data request. The admission path keeps each generation's role-binding keys
//! (`App::bound_key`), so a change that reached the store or the configuration but not the
//! admission would be a privilege that survives its removal.
//!
//! The data request is an unrouted one on the served data listener: the data chain judges the
//! caller through the same `governed_key` a routed request is admitted by (the role-binding key for
//! an identity or the anonymous principal, the key as it stands now for a core-signed token), and
//! answers 404 to a caller it admits and the one 401 to one it does not verify. A core-signed token
//! whose key the operator disabled does not verify (its key no longer stands: 1.5.5's `keys` arm
//! answered it the one 401, and `GovState::verify_token_authority_for` still does).
//!
//! The verbs, by what they change (the closed list is `busbar_core_admin::verb::KernelVerb`):
//! - role bindings (`POST config/apply`; reload, rollback, `PUT config/settings` and an overlay
//!   reset publish a generation built the same way): a new App, whose key table starts empty;
//!   [`a_role_binding_edit_through_config_apply_judges_the_next_request_by_the_new_bindings`];
//! - a stored key (`POST keys/{id}/revoke`, `POST keys/{id}/rotate`, `DELETE keys/{id}`,
//!   `PATCH keys/{id}`): no new App; the key is re-read as it stands on every request and never
//!   enters the role-binding key table; one test each below. A key's scope and group edit is
//!   judged on the re-read row (`governance::tests::current_credential_tests`).

use busbar_contract::json::{self, JsonValueTrait as _};

/// The served deployment: the admin and data bases, the boot document, the server task.
struct Served {
    client: reqwest::Client,
    admin: String,
    data: String,
    document: json::Value,
    handle: tokio::task::JoinHandle<()>,
    /// What the deployment keeps alive while it serves.
    _kept: crate::distribution::rig::native_admin::Kept,
}

/// Serve a deployment whose data chain is `chain` and whose role bindings are `role_bindings`.
async fn serve(tag: &str, chain: json::Value, role_bindings: Option<json::Value>) -> Served {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store(&format!("{tag}-actual-store"));
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let plugins = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": chain, "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        // The data listener's explicit plaintext acceptance (BUSBAR-3172): the rig writes it into
        // the boot configuration only, and `apply_role_bindings` publishes this document again.
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "plugins": plugins,
        "advanced": {  },
        "identity-providers": {},
    });
    if let Some(role_bindings) = role_bindings {
        document["auth"]["role_bindings"] = role_bindings;
    }
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let data_addr = served.data_addr;
    let (addr, handle, kept) = served.into_parts();
    Served {
        client: reqwest::Client::new(),
        admin: format!("http://{addr}/api/v1/admin"),
        data: format!("http://{data_addr}"),
        document,
        handle,
        _kept: kept,
    }
}

impl Served {
    /// The data listener's answer to one unrouted request carrying `bearer` (or nothing).
    async fn data_status(&self, bearer: Option<&str>) -> u16 {
        let request = self
            .client
            .post(format!("{}/authority-change/v1/probe", self.data))
            .body("{}");
        let request = match bearer {
            Some(token) => request.bearer_auth(token),
            None => request,
        };
        request.send().await.unwrap().status().as_u16()
    }

    /// Mint a key through the admin API: its id and its token.
    async fn mint(&self, name: &str) -> (String, String) {
        let r = self
            .client
            .post(format!("{}/keys", self.admin))
            .bearer_auth("admintok")
            .json(&json::json!({ "name": name }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "admin create → 201");
        let created = json::parse_value(&r.bytes().await.unwrap()).unwrap();
        let id = created["id"].as_str().expect("the minted id").to_string();
        let token = created["token"]
            .as_str()
            .expect("the minted token")
            .to_string();
        (id, token)
    }

    /// `POST config/apply` of the boot document with `auth.role_bindings` replaced (`{}`: none).
    async fn apply_role_bindings(&self, role_bindings: json::Value) {
        let mut config = self.document.clone();
        config["auth"]["role_bindings"] = role_bindings;
        let body = json::json!({ "config": config, "providers": {} });
        let r = self
            .client
            .post(format!("{}/config/apply", self.admin))
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        assert_eq!(
            status,
            200,
            "the apply publishes: {}",
            r.text().await.unwrap_or_default()
        );
    }
}

/// The anonymous principal's binding, granting it a key. A binding for `anonymous` must name what
/// it may reach (INB-009, BUSBAR-3114: one naming no scope would grant a caller with no credential
/// everything), so it names the grant field the sibling admin fixtures name.
fn anonymous_bound() -> json::Value {
    json::json!({ "anonymous": { "*": { "allowed_pools": ["*"] } } })
}

/// Role binding edit: the anonymous principal is admitted while `role_bindings.anonymous` binds
/// it; the very next request after a `config/apply` that removes the binding is refused, and the
/// next after one that restores it is admitted again. Each request is judged by the bindings the
/// apply published, never by a key bound under the ones it replaced.
#[tokio::test]
async fn a_role_binding_edit_through_config_apply_judges_the_next_request_by_the_new_bindings() {
    const CHILD: &str = "BUSBAR_ADMIN_AUTHORITY_BINDING_EDIT_CHILD";
    const WITNESS: &str = "actual root case a_role_binding_edit_through_config_apply completed";
    isolated!(CHILD, WITNESS);
    let served = serve(
        "authority-binding-edit",
        json::json!(["anonymous"]),
        Some(anonymous_bound()),
    )
    .await;
    // Warm: the generation has bound the anonymous principal's key.
    for _ in 0..3 {
        assert_eq!(
            served.data_status(None).await,
            404,
            "the bound anonymous principal is admitted"
        );
    }

    served.apply_role_bindings(json::json!({})).await;
    let refused = served.data_status(None).await;
    assert!(
        refused == 401 || refused == 403,
        "the next request after the binding was removed is refused, not admitted on the key bound \
         before (got {refused})"
    );
    assert_ne!(served.data_status(None).await, 404);

    served.apply_role_bindings(anonymous_bound()).await;
    assert_eq!(
        served.data_status(None).await,
        404,
        "the next request after the binding was restored is admitted again"
    );
    served.handle.abort();
    println!("{WITNESS}");
}

/// `POST keys/{id}/revoke`: the very next request with the key's token is refused.
#[tokio::test]
async fn a_key_revoked_through_the_admin_api_is_refused_on_the_next_request() {
    const CHILD: &str = "BUSBAR_ADMIN_AUTHORITY_REVOKE_CHILD";
    const WITNESS: &str = "actual root case a_key_revoked_through_the_admin_api completed";
    isolated!(CHILD, WITNESS);
    let served = serve("authority-revoke", json::json!(["keys"]), None).await;
    let (id, token) = served.mint("authority-revoke").await;
    assert_eq!(served.data_status(Some(&token)).await, 404, "admitted");
    assert_eq!(served.data_status(None).await, 401, "nothing presented");
    let r = served
        .client
        .post(format!("{}/keys/{id}/revoke", served.admin))
        .bearer_auth("admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "revoked");
    assert_eq!(
        served.data_status(Some(&token)).await,
        401,
        "the next request with a revoked key is the one 401"
    );
    served.handle.abort();
    println!("{WITNESS}");
}

/// `POST keys/{id}/rotate`: the very next request with the old token is refused, and the
/// replacement is admitted.
#[tokio::test]
async fn a_key_rotated_through_the_admin_api_retires_the_old_token_on_the_next_request() {
    const CHILD: &str = "BUSBAR_ADMIN_AUTHORITY_ROTATE_CHILD";
    const WITNESS: &str = "actual root case a_key_rotated_through_the_admin_api completed";
    isolated!(CHILD, WITNESS);
    let served = serve("authority-rotate", json::json!(["keys"]), None).await;
    let (id, old) = served.mint("authority-rotate").await;
    assert_eq!(served.data_status(Some(&old)).await, 404, "admitted");
    let r = served
        .client
        .post(format!("{}/keys/{id}/rotate", served.admin))
        .bearer_auth("admintok")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "rotated: {}", r.status());
    let rotated = json::parse_value(&r.bytes().await.unwrap()).unwrap();
    assert_eq!(rotated["id"], id.as_str(), "the same key");
    let new = rotated["token"]
        .as_str()
        .expect("the replacement token")
        .to_string();
    assert_eq!(
        served.data_status(Some(&old)).await,
        401,
        "the next request with the rotated-out token is the one 401"
    );
    assert_eq!(
        served.data_status(Some(&new)).await,
        404,
        "the replacement is admitted"
    );
    served.handle.abort();
    println!("{WITNESS}");
}

/// `DELETE keys/{id}`: the very next request with the key's token is refused.
#[tokio::test]
async fn a_key_deleted_through_the_admin_api_is_refused_on_the_next_request() {
    const CHILD: &str = "BUSBAR_ADMIN_AUTHORITY_DELETE_CHILD";
    const WITNESS: &str = "actual root case a_key_deleted_through_the_admin_api completed";
    isolated!(CHILD, WITNESS);
    let served = serve("authority-delete", json::json!(["keys"]), None).await;
    let (id, token) = served.mint("authority-delete").await;
    assert_eq!(served.data_status(Some(&token)).await, 404, "admitted");
    let r = served
        .client
        .delete(format!("{}/keys/{id}", served.admin))
        .bearer_auth("admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 204, "deleted");
    assert_eq!(
        served.data_status(Some(&token)).await,
        401,
        "the next request with a deleted key is the one 401"
    );
    served.handle.abort();
    println!("{WITNESS}");
}

/// `PATCH keys/{id}` `enabled: false`: the very next request with the key's token is the one 401
/// (a disabled key's token no longer verifies, as in 1.5.5), and re-enabling admits the next one
/// again.
#[tokio::test]
async fn a_key_disabled_through_the_admin_api_is_refused_on_the_next_request() {
    const CHILD: &str = "BUSBAR_ADMIN_AUTHORITY_DISABLE_CHILD";
    const WITNESS: &str = "actual root case a_key_disabled_through_the_admin_api completed";
    isolated!(CHILD, WITNESS);
    let served = serve("authority-disable", json::json!(["keys"]), None).await;
    let (id, token) = served.mint("authority-disable").await;
    assert_eq!(served.data_status(Some(&token)).await, 404, "admitted");
    for (enabled, expected, what) in [
        (
            false,
            401,
            "the next request with a disabled key is the one 401",
        ),
        (true, 404, "the next request after re-enabling is admitted"),
    ] {
        let r = served
            .client
            .patch(format!("{}/keys/{id}", served.admin))
            .bearer_auth("admintok")
            .json(&json::json!({ "enabled": enabled }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "patched enabled={enabled}");
        assert_eq!(served.data_status(Some(&token)).await, expected, "{what}");
    }
    served.handle.abort();
    println!("{WITNESS}");
}

/// The publication's exclusive section holds every admission on every core, so it calls no plugin
/// and waits for no store (`busbar_contract::work_count::quiet`, opened by
/// `AdmissionGate::publishing`): a plugin crossing or store round trip inside it panics and is
/// recorded. A revocation publish (`config/apply` removing the binding that admits the anonymous
/// principal) and a full config publish (the boot document again, the binding restored), through
/// the actual store plugin, each take the section and breach it never.
#[tokio::test]
async fn a_config_publish_and_a_revocation_publish_call_no_plugin_and_no_store_under_the_gate() {
    use busbar_contract::work_count::{quiet_breaches, quiet_sections_named};
    const CHILD: &str = "BUSBAR_ADMIN_AUTHORITY_QUIET_PUBLICATION_CHILD";
    const WITNESS: &str = "actual root case a_config_publish_and_a_revocation_publish completed";
    isolated!(CHILD, WITNESS);
    // Only the publication's own section counts: an admission's decision is a quiet section too.
    let published = || quiet_sections_named(busbar_kernel::state::PUBLICATION_SECTION);
    let served = serve(
        "authority-quiet-publication",
        json::json!(["anonymous"]),
        Some(anonymous_bound()),
    )
    .await;
    assert_eq!(
        served.data_status(None).await,
        404,
        "the bound principal is admitted"
    );

    let opened = published();
    served.apply_role_bindings(json::json!({})).await;
    assert!(
        published() > opened,
        "the revocation publish held the admission gate exclusively"
    );
    assert_ne!(
        served.data_status(None).await,
        404,
        "revoked on the next request"
    );

    let opened = published();
    served.apply_role_bindings(anonymous_bound()).await;
    assert!(
        published() > opened,
        "the config publish held the admission gate exclusively"
    );
    assert_eq!(
        served.data_status(None).await,
        404,
        "restored on the next request"
    );

    assert_eq!(
        quiet_breaches(),
        Vec::<String>::new(),
        "a publication called a plugin or waited for the store inside its exclusive section"
    );
    served.handle.abort();
    println!("{WITNESS}");
}
