// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use axum::http::StatusCode;
use busbar_contract::json;
use busbar_contract::json::JsonValueTrait as _;
use busbar_core_admin::admin_state::AppAdmin as _;
use busbar_kernel::audit_ring;
use std::sync::Arc;

use crate::root::test_plugins as plugins;
use crate::test_common as common;

use busbar_contract::persistence::*;
struct RefusesKeyWrites(Arc<dyn PersistenceBackend>);
impl PersistenceBackend for RefusesKeyWrites {
    fn info(&self) -> BackendInfo {
        self.0.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.0.clock(dataset)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.0.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.0.scan(request)
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            if candidate
                .candidate()
                .mutations
                .iter()
                .any(|mutation| match mutation {
                    Mutation::Put { address, .. } | Mutation::Delete(address) => {
                        address.namespace
                            == busbar_kernel::governance::persistence::identity::NAMESPACE.0
                    }
                    Mutation::DeleteRange { namespace, .. } => {
                        *namespace == busbar_kernel::governance::persistence::identity::NAMESPACE
                    }
                })
            {
                return Err(Failure::Refused);
            }
            self.0.commit(candidate, key).await
        })
    }
}

const PROVISION_FAIL_GROUP: &str = "user:alice-mint-fail";

const PROVISION_FAIL_RESOURCE: &str = "group:user:alice-mint-fail";

const PROVISION_FAIL_VERSION_SUMMARY: &str = "group.provision group:user:alice-mint-fail";

#[tokio::test]
async fn mint_failure_after_the_provision_commit_still_records_the_committed_group() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("provision-mint-fault");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let signing_key = directory.join("signing.key");
    std::fs::write(&signing_key, [7u8; 32]).expect("write the configured signing key");
    let operator = crate::root::test_plugins::bind_operator();
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let document = serde_json::json!({
        "providers": {},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "groups": { "team": {} },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    // The deployment boots and serves in the production order, on its native listeners (the
    // native admin authority judges a request only on the admission the native listener gave
    // it), over a Store that refuses every identity write: the provision commits, the mint fails.
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .wrap_store(|store| Arc::new(RefusesKeyWrites(store))),
    )
    .await;
    let handle = Arc::clone(served.handle());
    let (address, serving_task, _served) = served.into_parts();
    let client = crate::root::test_plugins::operator_client();
    let client = crate::root::test_plugins::operator_client();
    let versions_before = handle
        .load()
        .versions()
        .list(0, busbar_core_admin::v1::contract::LIST_LIMIT_MAX)
        .len();

    let response = client
        .post(format!("http://{address}/api/v1/admin/keys"))
        .json(&json::json!({"name":"k", "group":PROVISION_FAIL_GROUP,"parent":"team"}))
        .send()
        .await
        .expect("the actual admin surface answers");
    let status = response.status();
    let body = response.text().await.expect("the answer body reads");
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "the mint half fails, so the request fails: {body}"
    );

    let live = handle.load();
    assert!(
        live.groups_registry.contains_key(PROVISION_FAIL_GROUP),
        "the auto-provisioned leaf is committed and live"
    );
    assert!(
        live.cost.group_named(PROVISION_FAIL_GROUP).is_some(),
        "and it is in the enforcement model, so a retry can bind to it"
    );

    assert!(
        busbar_kernel::audit::auditlog::AUDIT_LOG
            .list_filtered(
                0,
                audit_ring::MAX_AUDIT_ENTRIES,
                Some("group.provision"),
                Some(PROVISION_FAIL_RESOURCE)
            )
            .iter()
            .any(|e| e.outcome == audit_ring::OUTCOME_APPLIED),
        "the committed provision is in the audit trail"
    );
    let versions = live
        .versions()
        .list(0, busbar_core_admin::v1::contract::LIST_LIMIT_MAX);
    assert!(
        versions.len() > versions_before,
        "the committed provision is in the version log"
    );
    let entry = versions
        .iter()
        .find(|v| v.summary.contains(PROVISION_FAIL_VERSION_SUMMARY))
        .expect("the version entry names the provisioned group");

    assert_eq!(
        entry.version, live.config_version,
        "the version entry is attributed to the snapshot that was actually committed"
    );

    let audit_rows_before = busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(
            0,
            audit_ring::MAX_AUDIT_ENTRIES,
            Some("group.provision"),
            Some(PROVISION_FAIL_RESOURCE),
        )
        .len();
    let status = client
        .post(format!("http://{address}/api/v1/admin/keys"))
        .json(&json::json!({"name":"k", "group":PROVISION_FAIL_GROUP,"parent":"team"}))
        .send()
        .await
        .expect("the actual admin surface answers")
        .status();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        busbar_kernel::audit::auditlog::AUDIT_LOG
            .list_filtered(
                0,
                audit_ring::MAX_AUDIT_ENTRIES,
                Some("group.provision"),
                Some(PROVISION_FAIL_RESOURCE)
            )
            .len(),
        audit_rows_before,
        "a retry against the now-existing group does not re-provision"
    );
    serving_task.abort();
}

#[tokio::test]
async fn auto_provision_stops_at_the_group_ceiling() {
    use std::time::Duration;
    const CHILD: &str = "BUSBAR_ADMIN_GROUP_CEILING_CHILD";
    const WITNESS: &str = "actual OIDC group ceiling assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");

    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("admin-group-ceiling");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([9u8; 32]))
        .expect("write the actual configured signing key");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let document = serde_json::json!({
        "providers": {},
        "identity-providers": {
            "test-scope-module": { "module": oidc_module, "max_admin_scope": "full", "settings": common::credentials::settings("api://admin-group-ceiling") }
        },
        "auth": {
            "chain": [], "admin_auth": ["test-scope-module"], "signing_key": { "file": signing },
            "key_ttl": "1h",
            "role_bindings": { "test-scope-module": { "minters": { "admin_scope": "full" } } }
        },
        "groups": { "team": {} },
        "limits": { "max_auto_provisioned_groups": 2 },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    // The deployment boots and serves in the production order, on its native listeners: the
    // native admin authority judges a request only on the admission the native listener gave it.
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config),
    )
    .await;
    let handle = Arc::clone(served.handle());
    let (address, _server, _served) = served.into_parts();
    let client = reqwest::Client::new();
    const SUBJECT: &str = "test:ceiling-audit";
    static ACCEPTED: std::sync::OnceLock<
        std::sync::Mutex<Option<tokio::sync::oneshot::Sender<audit_ring::AuditEntry>>>,
    > = std::sync::OnceLock::new();
    fn accepted(entry: &audit_ring::AuditEntry) {
        if entry.action == "key.create"
            && entry.resource == "key:-"
            && entry.principal == common::credentials::principal_id(SUBJECT)
        {
            if let Some(sender) = ACCEPTED.get().and_then(|slot| slot.lock().unwrap().take()) {
                let _ = sender.send(entry.clone());
            }
        }
    }
    let token = common::credentials::token_for(
        "test:ceiling-audit",
        &["minters"],
        "api://admin-group-ceiling",
    );
    let request = |name: &str, group: &str| {
        client
            .post(format!("http://{address}/api/v1/admin/keys"))
            .bearer_auth(&token)
            .json(&json::json!({"name":name,"group":group,"parent":"team"}))
            .send()
    };
    let first = tokio::time::timeout(Duration::from_secs(10), request("k1", "user:alice"))
        .await
        .expect("the actual first mint is bounded")
        .expect("the actual admin surface answers");
    assert_eq!(
        first.status(),
        StatusCode::CREATED,
        "the first self-mint provisions its leaf"
    );
    tokio::time::timeout(Duration::from_secs(10), first.bytes())
        .await
        .expect("the actual mint body is bounded")
        .unwrap();
    let (send, receive) = tokio::sync::oneshot::channel();
    ACCEPTED
        .set(std::sync::Mutex::new(Some(send)))
        .expect("the isolated observer installs once");
    busbar_kernel::audit::auditlog::install_accepted_entry_test_hook(accepted);
    let second = tokio::time::timeout(Duration::from_secs(10), request("k2", "user:bob"))
        .await
        .expect("the actual ceiling mint is bounded")
        .expect("the actual admin surface answers");
    assert_eq!(
        second.status(),
        StatusCode::CONFLICT,
        "the ceiling refuses the next auto-provision"
    );
    assert!(
        !handle.load().groups_registry.contains_key("user:bob"),
        "and nothing was provisioned"
    );
    tokio::time::timeout(Duration::from_secs(10), second.bytes())
        .await
        .expect("the actual refusal body is bounded")
        .unwrap();
    let recorded = tokio::time::timeout(Duration::from_secs(5), receive)
        .await
        .expect("the ceiling refusal audit must be published")
        .expect("the actual accepted audit callback remains registered");
    assert_eq!(
        recorded.outcome,
        audit_ring::OUTCOME_REJECTED,
        "the ceiling refusal must write its own `key.create`/rejected audit row"
    );
    let third = tokio::time::timeout(Duration::from_secs(10), request("k3", "user:alice"))
        .await
        .expect("the actual repeat mint is bounded")
        .expect("the actual admin surface answers");
    assert_eq!(
        third.status(),
        StatusCode::CREATED,
        "a mint that provisions nothing is unaffected by the ceiling"
    );
    tokio::time::timeout(Duration::from_secs(10), third.bytes())
        .await
        .expect("the actual repeat body is bounded")
        .unwrap();
    println!("{WITNESS}");
}
