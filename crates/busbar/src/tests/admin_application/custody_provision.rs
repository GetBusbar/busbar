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
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
            "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
            "groups": { "team": {} },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let crate::root::min3_boot::fixture::Fixture {
        backend: opened,
        rules,
        owners,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual signed Store opens through the normal bootstrap");
    let core = crate::root::real_store::core_over(Arc::new(RefusesKeyWrites(opened))).await;
    let serving = crate::root::min3_boot::fixture::ServingFixture::over(owners, core.clone());
    let served_config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves for the native admin authority");
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(core.clone())
        .expect("the actual Store provides the provision commit's durable overlay");
    let (mut app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        Some(overlay),
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(core.clone()),
        false,
    )
    .await
    .expect("the actual product builds the provision deployment");
    // The native admin authority over the deployment's opened auth instances, installed as main
    // completes the boot: without it no admin credential verifies and every request is a 401.
    let auth = serving
        .auth(&served_config, &app)
        .await
        .expect("every configured identity provider opens as serving opens it");
    let epoch = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    crate::root::min3_admin_auth::install(&mut app, Arc::clone(&auth.set), epoch)
        .expect("the native admin chain installs");

    limits.stage_boot();
    crate::root::kernel::ROOT_CARD
        .keep_in_store(core, 101)
        .expect("native rate history binding");
    crate::root::kernel::ROOT_CARD
        .boot_in_store(None)
        .await
        .expect("the actual rate-card Store boots before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);
    busbar_kernel::boot::hydrate_all(&app)
        .await
        .expect("the actual root hydrates its audit stream");
    let (_data, admin, handle) =
        busbar_kernel::build_split_routers_with_limits(app, 1 << 20, 0, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let address = listener.local_addr().expect("an address");
    let serving_task = tokio::spawn(async move { axum::serve(listener, admin).await });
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
    let deploy = busbar_kernel::config::deploy_from_deserializer(serde_json::json!({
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
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    }), &crate::root::boot::axis_test_grammar())
    .expect("the product deployment parses");
    let mut config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    config.limits.max_auto_provisioned_groups = 2;
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    // The start stage over this plugins: block, as main runs it before any configuration is
    // read: the dropped-in OIDC image is published as a native auth image, so its module word
    // answers the admin chain.
    crate::root::test_plugins::bind_operator_with_plugins(&plugin_config);
    let crate::root::min3_boot::fixture::Admitted {
        core: anchor,
        rules,
    } = crate::root::test_plugins::bootstrap_fresh_application_store(
        &config,
        &plugin_config,
        &directory,
    )
    .await
    .expect("the actual Store bootstraps its config authority");
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional config records");
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        Some(overlay.clone()),
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(anchor),
        true,
    )
    .await
    .expect("the actual product builds the session deployment");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds the node book before rates commit");
    limits
        .keep()
        .await
        .expect("the product limits commit after the book opens");
    if let Some(rotate) = rotate {
        rotate.await;
    }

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
    let app = Arc::new(app);
    busbar_kernel::boot::hydrate_all(&app)
        .await
        .expect("the actual root hydrates its ceiling audit stream");
    let (router, handle) = busbar_kernel::build_router_with_limits(app, 1 << 20, 0, false);
    let request = |name: &str, group: &str| {
        axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/admin/keys")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json::json!({
                    "name":name,"group":group,"parent":"team",
                })
                .to_string(),
            ))
            .unwrap()
    };
    let first = tokio::time::timeout(
        Duration::from_secs(10),
        tower::ServiceExt::oneshot(router.clone(), request("k1", "user:alice")),
    )
    .await
    .expect("the actual first mint is bounded")
    .unwrap();
    assert_eq!(
        first.status(),
        StatusCode::CREATED,
        "the first self-mint provisions its leaf"
    );
    tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(first.into_body(), 64 * 1024),
    )
    .await
    .expect("the actual mint body is bounded")
    .unwrap();
    let (send, receive) = tokio::sync::oneshot::channel();
    ACCEPTED
        .set(std::sync::Mutex::new(Some(send)))
        .expect("the isolated observer installs once");
    busbar_kernel::audit::auditlog::install_accepted_entry_test_hook(accepted);
    let second = tokio::time::timeout(
        Duration::from_secs(10),
        tower::ServiceExt::oneshot(router.clone(), request("k2", "user:bob")),
    )
    .await
    .expect("the actual ceiling mint is bounded")
    .unwrap();
    assert_eq!(
        second.status(),
        StatusCode::CONFLICT,
        "the ceiling refuses the next auto-provision"
    );
    assert!(
        !handle.load().groups_registry.contains_key("user:bob"),
        "and nothing was provisioned"
    );
    tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(second.into_body(), 64 * 1024),
    )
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
    let third = tokio::time::timeout(
        Duration::from_secs(10),
        tower::ServiceExt::oneshot(router, request("k3", "user:alice")),
    )
    .await
    .expect("the actual repeat mint is bounded")
    .unwrap();
    assert_eq!(
        third.status(),
        StatusCode::CREATED,
        "a mint that provisions nothing is unaffected by the ceiling"
    );
    tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(third.into_body(), 64 * 1024),
    )
    .await
    .expect("the actual repeat body is bounded")
    .unwrap();
    println!("{WITNESS}");
}
