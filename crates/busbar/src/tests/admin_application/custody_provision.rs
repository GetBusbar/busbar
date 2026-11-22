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
        owners: _owners,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual signed Store opens through the normal bootstrap");
    let core = crate::root::real_store::core_over(Arc::new(RefusesKeyWrites(opened))).await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(core.clone())
        .expect("the actual Store provides the provision commit's durable overlay");
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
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
    let serving = tokio::spawn(async move { axum::serve(listener, admin).await });
    let client = crate::root::test_plugins::operator_client();
    let versions_before = handle
        .load()
        .versions()
        .list(0, busbar_core_admin::v1::contract::LIST_LIMIT_MAX)
        .len();

    let status = client
        .post(format!("http://{address}/api/v1/admin/keys"))
        .json(&json::json!({"name":"k", "group":PROVISION_FAIL_GROUP,"parent":"team"}))
        .send()
        .await
        .expect("the actual admin surface answers")
        .status();
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "the mint half fails, so the request fails"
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
    serving.abort();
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
    // The deployment as served: its admin chain is the native admin authority over the actual
    // Store and the signed OIDC image, so every request below is judged as a real operator's is.
    let document = serde_json::json!({
        "providers": {},
        "outbound": { "block_private_addresses": false },
        "identity-providers": {
            "test-scope-module": { "module": oidc_module, "max_admin_scope": "full", "settings": common::credentials::settings("api://admin-group-ceiling") }
        },
        "auth": {
            "chain": ["anonymous"], "admin_auth": ["test-scope-module"], "signing_key": { "file": signing },
            "key_ttl": "1h",
            "role_bindings": { "test-scope-module": { "minters": { "admin_scope": "full" } } }
        },
        "groups": { "team": {} },
        "limits": { "max_auto_provisioned_groups": 2 },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    let mut document = json::parse_value(
        serde_json::to_string(&document)
            .expect("the deployment document renders")
            .as_bytes(),
    )
    .expect("the deployment document is JSON");
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    // A group change (mint auto-provisioning) builds its generation over the files the App was
    // started from: the root is started from files that define exactly these groups, and those
    // files carry the plaintext acceptance every fixture listener carries.
    let mut file_document = document.clone();
    file_document["listen_insecure_transport"] =
        json::json!({ "accept": ["plaintext"], "reason": "test fixture listener" });
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&file_document).expect("the file document renders"),
    )
    .expect("write the configuration file the root is started from");
    std::fs::write(&providers_path, b"{}").expect("write the providers file");
    let (address, serving, kept) = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .base_groups(std::iter::once("team".to_owned()).collect())
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await
    .into_parts();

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
    let client = reqwest::Client::new();
    let mint = |name: &'static str, group: &'static str| {
        let request = client
            .post(format!("http://{address}/api/v1/admin/keys"))
            .header("authorization", format!("Bearer {token}"))
            .json(&json::json!({ "name": name, "group": group, "parent": "team" }));
        async move {
            let response = tokio::time::timeout(Duration::from_secs(10), request.send())
                .await
                .expect("the actual mint is bounded")
                .expect("the native admin listener answers");
            let status = response.status();
            let body = tokio::time::timeout(Duration::from_secs(10), response.bytes())
                .await
                .expect("the actual mint body is bounded")
                .expect("the actual mint body reads");
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };
    let (status, body) = mint("k1", "user:alice").await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the first self-mint provisions its leaf: {body}"
    );
    let (send, receive) = tokio::sync::oneshot::channel();
    ACCEPTED
        .set(std::sync::Mutex::new(Some(send)))
        .expect("the isolated observer installs once");
    busbar_kernel::audit::auditlog::install_accepted_entry_test_hook(accepted);
    let (status, body) = mint("k2", "user:bob").await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the ceiling refuses the next auto-provision: {body}"
    );
    assert!(
        !kept
            .handle()
            .load()
            .groups_registry
            .contains_key("user:bob"),
        "and nothing was provisioned"
    );
    let recorded = tokio::time::timeout(Duration::from_secs(5), receive)
        .await
        .expect("the ceiling refusal audit must be published")
        .expect("the actual accepted audit callback remains registered");
    assert_eq!(
        recorded.outcome,
        audit_ring::OUTCOME_REJECTED,
        "the ceiling refusal must write its own `key.create`/rejected audit row"
    );
    let (status, body) = mint("k3", "user:alice").await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a mint that provisions nothing is unaffected by the ceiling: {body}"
    );
    serving.abort();
    println!("{WITNESS}");
}
