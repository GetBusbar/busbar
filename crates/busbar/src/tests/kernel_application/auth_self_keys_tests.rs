// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use crate::root::test_plugins as plugins;

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::persistence::*;

// Each independent deployment owns a process-local root rate history. Keep
// the policy matrix intact while giving every Store attachment its own process.
async fn isolated_native_case(case: String) -> bool {
    const CASE: &str = "BUSBAR_SELF_KEYS_NATIVE_CASE";
    if let Ok(selected) = std::env::var(CASE) {
        return selected == case;
    }
    let name = std::thread::current().name().unwrap().to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CASE, case)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

struct ObservedBackend {
    actual: Arc<dyn PersistenceBackend>,
    record_writes: std::sync::atomic::AtomicUsize,
    transactions: std::sync::atomic::AtomicUsize,
}
impl PersistenceBackend for ObservedBackend {
    fn info(&self) -> BackendInfo {
        self.actual.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.actual.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.actual.scan(request)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.actual.clock(dataset)
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        let overlay_writes = candidate
            .candidate()
            .mutations
            .iter()
            .filter(|mutation| {
                let Mutation::Put { address, .. } = mutation else {
                    return false;
                };
                busbar_kernel::persistence::scoped::migration_authorizes(
                    true,
                    "busbar.config.overlay",
                    "busbar.config.overlay.v1",
                    address,
                )
            })
            .count();
        if overlay_writes > 0 {
            self.transactions
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.record_writes
                .fetch_add(overlay_writes, std::sync::atomic::Ordering::SeqCst);
        }
        self.actual.commit(candidate, key)
    }
}

/// The configuration file a deployment that provisions a personal group is booted from, in its
/// fixture directory.
const CONFIG_FILE: &str = "config.json";

/// The principal the fixture verifier names the subject `subject` of its default issuer by
/// (`crate::distribution::fixture_verifier::principal_id`).
const SUBJECT_PRINCIPAL: &str =
    "fixture-v1:68747470733a2f2f6973737565722e6532652e696e76616c6964:subject";
/// The personal group a self-serve exchange provisions for [`SUBJECT_PRINCIPAL`].
const SUBJECT_GROUP: &str =
    "user:fixture-v1:68747470733a2f2f6973737565722e6532652e696e76616c6964:subject";

/// `document` as the operator's configuration file states it, written to [`CONFIG_FILE`] in
/// `directory`, and returned to be parsed as the boot parses it. A self-serve exchange provisions
/// the caller's personal group by building a fresh generation over that file (8df037790e, T193),
/// so a deployment with no file provisions nothing ("could not issue a key"). The file states the
/// deployment's plugin policy and the plaintext test listener's acceptance, so the generation
/// rebuilt from it is the one served.
fn on_disk(directory: &std::path::Path, mut document: serde_json::Value) -> serde_json::Value {
    let plugins = json::to_string(&plugins::trusted_config_document(directory))
        .expect("the plugin policy serializes");
    document["plugins"] = serde_json::from_str(&plugins).expect("the plugin policy is JSON");
    document["listen_insecure_transport"] =
        serde_json::json!({ "accept": ["plaintext"], "reason": "test fixture data listener" });
    std::fs::write(
        directory.join(CONFIG_FILE),
        serde_json::to_vec_pretty(&document).expect("the document serializes"),
    )
    .expect("write the configuration file");
    document
}

/// Every line logged at any level on the thread whose default subscriber it is.
#[derive(Clone, Default)]
struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogCapture {
    fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync {
        let writer = self.clone();
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish()
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[tokio::test]
async fn exchange_provisions_user_leaf_from_child_default_and_key_is_usable() {
    // FINISH-g4 round 4 (12): the kernel mint path writes the key to no log. Every line this
    // current-thread test logs, at any level, through both mints on the actual Store, is captured.
    let logs = LogCapture::default();
    let _logging = tracing::subscriber::set_default(logs.subscriber());
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("auth-self-group-provision");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let verifier_module = crate::distribution::fixture_verifier::install(&directory);
    // The admin credential every deployment states (BUSBAR-3115): the first-party operator one.
    let operator = crate::root::test_plugins::bind_operator_with_plugins(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let operator_secret = directory.join("operator-token");
    std::fs::write(&operator_secret, "admintok").expect("write the configured operator secret");
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([9u8; 32]))
        .expect("write the actual configured signing key");
    let deploy = busbar_kernel::config::deploy_from_deserializer(on_disk(&directory, serde_json::json!({
        "providers": {},
        "identity-providers": {
            "corp": { "module": verifier_module, "settings": crate::distribution::fixture_verifier::settings("api://auth-self-groups") },
            (operator): { "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_secret) } }
        },
        "auth": {
            "chain": ["corp"], "admin_auth": [operator], "signing_key": { "file": signing },
            "key_ttl": "1h",
            "role_bindings": { "corp": { "eng": { "group": "team" } } }
        },
        "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    })), &crate::root::boot::axis_test_grammar())
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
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
        (Some(directory.join(CONFIG_FILE)), None),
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
        .expect("the actual Store binds rate-card history and usage recovery before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store supplies governance")
        .clone();
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(app));

    let mut principal = busbar_kernel::auth::Principal::from_id("sam");
    principal.roles = vec!["eng".to_string()];
    let before = handle.load();
    let first = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        busbar_kernel::auth::login::issue_self_key(
            &before,
            &handle,
            "corp",
            principal.clone(),
            false,
        ),
    )
    .await
    .expect("the actual first mint completes within ten seconds");
    let (group, secret) = match first {
        busbar_kernel::auth::login::SelfKeyIssue::Issued { group, secret, .. } => (group, secret),
        _ => panic!("the actual first exchange issues a key"),
    };
    assert_eq!(group, "user:sam");
    let current = handle.load();
    let registry = &current.groups_registry;
    let leaf = registry
        .get("user:sam")
        .expect("the actual transaction published the user leaf");
    assert_eq!(
        leaf.parent.as_deref(),
        Some("team"),
        "leaf parented under the team"
    );
    assert_eq!(
        leaf.limits,
        registry["team"].child_default.as_ref().unwrap().limits,
        "leaf limits stamped from the team's child_default"
    );
    assert!(
        !leaf.limits.is_empty(),
        "child_default limits actually copied onto the leaf"
    );
    assert!(current.cost.group_named("user:sam").is_some());
    let key = gov
        .verify_token(
            secret.expose(&busbar_kernel::seal::lend()),
            busbar_kernel::store::now(),
            None,
        )
        .expect("the minted real key verifies");
    let binding = gov
        .lookup_by_sub(&key.id)
        .expect("the actual Store holds the minted binding");
    // The product tops up this node's fleet credit before every admission
    // (`RequestAllocation::prepare_fleet_caps`); the new leaf holds no lease until it does.
    gov.prepare_fleet_caps(&current.cost, &binding, "", busbar_kernel::store::now())
        .await;
    let admitted = gov.try_admit(
        &current.cost,
        &binding,
        "unused-pool",
        busbar_kernel::store::now(),
    );
    assert!(
        admitted.is_ok(),
        "the actual key is admitted through its published enforcement chain (not MissingGroup): {:?}",
        admitted.as_ref().err()
    );
    let persisted = overlay
        .read_required_async()
        .await
        .expect("read the actual Store overlay")
        .expect("group provisioning persisted a real overlay generation");
    assert_eq!(persisted.groups.get("user:sam"), Some(leaf));
    let second = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        busbar_kernel::auth::login::issue_self_key(&current, &handle, "corp", principal, false),
    )
    .await
    .expect("the actual second mint completes within ten seconds");
    let second_secret = match second {
        busbar_kernel::auth::login::SelfKeyIssue::Issued { secret, .. } => secret,
        _ => panic!("the actual second exchange reuses the key"),
    };
    let second_key = gov
        .verify_token(
            second_secret.expose(&busbar_kernel::seal::lend()),
            busbar_kernel::store::now(),
            None,
        )
        .expect("the reissued real key verifies");
    assert_eq!(second_key.id, key.id, "same deterministic key row");
    assert_eq!(
        handle.load().groups_registry.len(),
        2,
        "team + exactly one user leaf (no duplicate)"
    );
    let self_rows = gov
        .all_keys_async()
        .await
        .unwrap()
        .into_iter()
        .filter(|key| {
            key.enabled && key.deleted_at.is_none() && key.group.as_deref() == Some("user:sam")
        })
        .count();
    assert_eq!(self_rows, 1, "exactly one key binding");
    tracing::info!("the self-serve mints are done");
    let logged = logs.text();
    assert!(
        logged.contains("the self-serve mints are done"),
        "the log capture works: {logged}"
    );
    for minted in [&secret, &second_secret] {
        assert!(
            !logged.contains(minted.expose(&busbar_kernel::seal::lend()).as_str()),
            "a minted key was logged"
        );
    }
}

#[tokio::test]
async fn existing_self_leaf_refuses_a_changed_team_before_issue_or_refresh() {
    for refresh in [false, true] {
        if !isolated_native_case(format!("refresh-{refresh}")).await {
            continue;
        }
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch("auth-self-group-refuse-rehome");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = crate::root::test_plugins::application_store_settings(&directory);
        assert!(
            settings.is_object(),
            "the actual store settings are an object"
        );
        let verifier_module = crate::distribution::fixture_verifier::install(&directory);
        // The admin credential every deployment states (BUSBAR-3115): the first-party operator one.
        let operator = crate::root::test_plugins::bind_operator_with_plugins(
            &crate::root::test_plugins::trusted_config(&directory),
        );
        let operator_secret = directory.join("operator-token");
        std::fs::write(&operator_secret, "admintok").expect("write the configured operator secret");
        let signing = directory.join("signing-key");
        std::fs::write(&signing, hex::encode([9u8; 32]))
            .expect("write the actual configured signing key");
        let deploy = busbar_kernel::config::deploy_from_deserializer(serde_json::json!({
            "providers": {},
            "identity-providers": {
                "corp": { "module": verifier_module, "settings": crate::distribution::fixture_verifier::settings("api://auth-self-groups") },
            (operator): { "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_secret) } }
            },
            "auth": {
                "chain": ["corp"], "admin_auth": [operator], "signing_key": { "file": signing },
                "key_ttl": "1h",
                "role_bindings": { "corp": { "eng": { "group": "team-b" } } }
            },
            "groups": {
                "team-a": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } },
                "team-b": {},
                "user:sam": { "parent": "team-a", "limits": [{ "budget": 37, "per": "month" }] }
            },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }), &crate::root::boot::axis_test_grammar())
        .expect("the product deployment parses");
        let config = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the product deployment resolves");
        let plugin_config = crate::root::test_plugins::trusted_config(&directory);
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
        let _book = crate::root::boot::book(&app, &module).await.expect(
            "the actual Store binds rate-card history and usage recovery before activation",
        );
        limits.keep().await.expect("the product limits commit");
        if let Some(rotate) = rotate {
            rotate.await;
        }
        let app = Arc::new(app);
        let gov = app
            .governance
            .as_ref()
            .expect("the real Store supplies governance")
            .clone();
        let handle = Arc::new(busbar_kernel::state::AppHandle::new(app));
        let before = handle.load();
        let overlay_before = overlay
            .read_bytes_async()
            .await
            .expect("read the actual overlay before refusal");

        let old = if refresh {
            let now = busbar_kernel::store::now();
            Some(
                gov.issue_self("sam", "corp", None, now.saturating_add(3600), now)
                    .await
                    .expect("the original team credential can be issued")
                    .1,
            )
        } else {
            None
        };
        let mut principal = busbar_kernel::auth::Principal::from_id("sam");
        principal.roles = vec!["eng".to_string()];
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            busbar_kernel::auth::login::issue_self_key(
                &before, &handle, "corp", principal, refresh,
            ),
        )
        .await
        .expect("the actual re-home refusal completes within ten seconds");
        assert!(matches!(
            result,
            busbar_kernel::auth::login::SelfKeyIssue::Failed
        ));
        assert!(
            Arc::ptr_eq(&before, &handle.load()),
            "refusal must not swap the group tree"
        );
        assert_eq!(
            overlay
                .read_bytes_async()
                .await
                .expect("read the actual overlay after refusal"),
            overlay_before,
            "refusal must not persist a changed group"
        );
        if let Some(old) = old {
            assert!(
                gov.verify_token(&old, busbar_kernel::store::now(), None)
                    .is_some(),
                "refused refresh must not invalidate the existing token"
            );
        } else {
            assert!(
                gov.all_keys_async()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|key| key.enabled
                        && key.deleted_at.is_none()
                        && key.group.as_deref() == Some("user:sam"))
                    .count()
                    == 0,
                "refused issue must not mint a binding"
            );
        }
    }
}

#[tokio::test]
async fn existing_self_leaf_with_matching_team_reuses_the_snapshot_without_persistence() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("auth-self-group-reuse");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let verifier_module = crate::distribution::fixture_verifier::install(&directory);
    // The admin credential every deployment states (BUSBAR-3115): the first-party operator one.
    let operator = crate::root::test_plugins::bind_operator_with_plugins(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let operator_secret = directory.join("operator-token");
    std::fs::write(&operator_secret, "admintok").expect("write the configured operator secret");
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([9u8; 32]))
        .expect("write the actual configured signing key");
    let deploy = busbar_kernel::config::deploy_from_deserializer(serde_json::json!({
        "providers": {},
        "identity-providers": {
            "corp": { "module": verifier_module, "settings": crate::distribution::fixture_verifier::settings("api://auth-self-groups") },
            (operator): { "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_secret) } }
        },
        "auth": {
            "chain": ["corp"], "admin_auth": [operator], "signing_key": { "file": signing },
            "key_ttl": "1h",
            "role_bindings": { "corp": { "eng": { "group": "team-a" } } }
        },
        "groups": {
            "team-a": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } },
            "team-b": {},
            "user:sam": { "parent": "team-a", "limits": [{ "budget": 37, "per": "month" }] }
        },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    }), &crate::root::boot::axis_test_grammar())
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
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
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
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
        .expect("the actual Store binds rate-card history and usage recovery before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store supplies governance")
        .clone();
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(app));
    let before = handle.load();
    assert!(
        before.overlay_path.is_none(),
        "precondition: no writable overlay is supplied"
    );
    let mut principal = busbar_kernel::auth::Principal::from_id("sam");
    principal.roles = vec!["eng".to_string()];
    for refresh in [false, false, true] {
        let issued = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            busbar_kernel::auth::login::issue_self_key(
                &before,
                &handle,
                "corp",
                principal.clone(),
                refresh,
            ),
        )
        .await
        .expect("the actual reuse completes within ten seconds");
        let (group, secret) = match issued {
            busbar_kernel::auth::login::SelfKeyIssue::Issued { group, secret, .. } => {
                (group, secret)
            }
            _ => panic!("an existing matching leaf needs no writable overlay"),
        };
        assert_eq!(group, "user:sam");
        assert!(
            Arc::ptr_eq(&before, &handle.load()),
            "re-login must preserve the snapshot and customized limits"
        );
        assert!(gov
            .verify_token(
                secret.expose(&busbar_kernel::seal::lend()),
                busbar_kernel::store::now(),
                None
            )
            .is_some());
    }
    assert_eq!(
        gov.all_keys_async()
            .await
            .unwrap()
            .into_iter()
            .filter(|key| key.enabled
                && key.deleted_at.is_none()
                && key.group.as_deref() == Some("user:sam"))
            .count(),
        1
    );
}

#[tokio::test]
async fn proof_self_mint_disabled_refuses_self_serve() {
    for self_mint in [Some(true), Some(false), None] {
        if !isolated_native_case(format!("self-mint-{self_mint:?}")).await {
            continue;
        }
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch("auth-self-mint-policy");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = crate::root::test_plugins::application_store_settings(&directory);
        assert!(
            settings.is_object(),
            "the actual store settings are an object"
        );
        let verifier_module = crate::distribution::fixture_verifier::install(&directory);
        // The admin credential every deployment states (BUSBAR-3115): the first-party operator one.
        let operator = crate::root::test_plugins::bind_operator_with_plugins(
            &crate::root::test_plugins::trusted_config(&directory),
        );
        let operator_secret = directory.join("operator-token");
        std::fs::write(&operator_secret, "admintok").expect("write the configured operator secret");
        let signing = directory.join("signing-key");
        std::fs::write(&signing, hex::encode([9u8; 32]))
            .expect("write the actual configured signing key");
        let deploy = busbar_kernel::config::deploy_from_deserializer(on_disk(&directory, serde_json::json!({
            "providers": {},
            "identity-providers": {
                "corp": { "module": verifier_module, "settings": crate::distribution::fixture_verifier::settings("api://auth-self-groups") },
            (operator): { "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_secret) } }
            },
            "auth": {
                "chain": ["corp"], "admin_auth": [operator], "signing_key": { "file": signing },
                "key_ttl": "1h", "policy": { "self_mint": self_mint },
                "role_bindings": { "corp": { "eng": { "group": "team" } } }
            },
            "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        })), &crate::root::boot::axis_test_grammar())
        .expect("the product deployment parses");
        let config = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the product deployment resolves");
        let plugin_config = crate::root::test_plugins::trusted_config(&directory);
        let mut observed = None;
        let fresh = crate::root::test_plugins::provision_fresh_application_store_with_backend(
            &config,
            &plugin_config,
            &directory,
            |actual| {
                let backend = Arc::new(ObservedBackend {
                    actual,
                    record_writes: std::sync::atomic::AtomicUsize::new(0),
                    transactions: std::sync::atomic::AtomicUsize::new(0),
                });
                observed = Some(backend.clone());
                backend
            },
        )
        .await
        .expect("the actual Store is provisioned through its primitive observer");
        // Serving over this one admitted Store: the native data chain below opens through it.
        let serving = fresh.serving();
        let crate::root::min3_boot::fixture::Admitted {
            core: anchor,
            rules,
        } = fresh
            .initialize_unmarked(&config, &plugin_config)
            .await
            .expect("the actual Store bootstraps its config authority");
        let observed = observed.expect("the primitive observer was installed");
        let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
            .expect("the actual Store supports conditional config records");
        let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
            crate::root::test_plugins::plaintext_listeners(config),
            plugin_config,
            Some(overlay.clone()),
            Default::default(),
            Default::default(),
            (Some(directory.join(CONFIG_FILE)), None),
            None,
            &rules,
            Some(anchor),
            true,
        )
        .await
        .expect("the actual product builds the session deployment");
        limits.stage_boot();
        let _book = crate::root::boot::book(&app, &module).await.expect(
            "the actual Store binds rate-card history and usage recovery before activation",
        );
        limits.keep().await.expect("the product limits commit");
        if let Some(rotate) = rotate {
            rotate.await;
        }
        let (app, _native) = super::auth_admit_tests::with_native_data_warming(
            app,
            &busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the product deployment resolves"),
            serving,
            &["corp"],
            // The fixture verifier holds no fetched key set, so no instance is warmed.
            &[],
        )
        .await;
        let gov = app
            .governance
            .as_ref()
            .expect("the actual Store supplies governance")
            .clone();
        let overlay_before = overlay
            .read_bytes_async()
            .await
            .expect("the actual overlay reads before exchange");
        let writes_before = observed
            .record_writes
            .load(std::sync::atomic::Ordering::SeqCst);
        let transactions_before = observed
            .transactions
            .load(std::sync::atomic::Ordering::SeqCst);
        let token = crate::distribution::fixture_verifier::structured_token_for(
            "subject",
            &["eng"],
            "api://auth-self-groups",
        );
        let router = busbar_kernel::build_router(app);
        let request = super::auth_admit_tests::charged(
            axum::http::Request::builder()
                .method("POST")
                .uri("/auth/token")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        );
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tower::ServiceExt::oneshot(router, request),
        )
        .await
        .expect("the real exchange completes within ten seconds")
        .unwrap();
        let status = response.status();
        let body = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            axum::body::to_bytes(response.into_body(), 64 * 1024),
        )
        .await
        .expect("the actual exchange body completes within ten seconds")
        .unwrap();
        let body: json::Value = json::parse_value(&body).unwrap();
        if self_mint == Some(false) {
            assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
            assert!(body.get("api_key").is_none(), "no credential is issued");
            assert!(
                gov.all_keys_async().await.unwrap().is_empty(),
                "the refused exchange must not write any key to its attached store"
            );
            assert_eq!(
                overlay.read_bytes_async().await.unwrap(),
                overlay_before,
                "no overlay publication"
            );
            assert_eq!(
                observed
                    .record_writes
                    .load(std::sync::atomic::Ordering::SeqCst),
                writes_before,
                "no overlay record staging was attempted"
            );
            assert_eq!(
                observed
                    .transactions
                    .load(std::sync::atomic::Ordering::SeqCst),
                transactions_before,
                "no overlay conditional candidate was submitted"
            );
        } else {
            assert_eq!(status, axum::http::StatusCode::OK, "{body}");
            let token = body["api_key"].as_str().expect("issued token");
            let key = gov
                .verify_token(token, busbar_kernel::store::now(), None)
                .expect("the exchange returns a usable signed key");
            assert_eq!(body["key_id"].as_str(), Some(key.id.as_str()));
            assert_eq!(key.group.as_deref(), Some(SUBJECT_GROUP));
            assert_eq!(
                gov.all_keys_async()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|key| key.enabled
                        && key.deleted_at.is_none()
                        && key.group.as_deref() == Some(SUBJECT_GROUP))
                    .count(),
                1
            );
            assert_eq!(gov.all_keys_async().await.unwrap().len(), 1);
            assert!(
                observed
                    .record_writes
                    .load(std::sync::atomic::Ordering::SeqCst)
                    > writes_before,
                "positive control: the actual allowed exchange stages its group record"
            );
            assert!(
                observed
                    .transactions
                    .load(std::sync::atomic::Ordering::SeqCst)
                    > transactions_before,
                "positive control: the actual allowed exchange submits its conditional candidate"
            );
        }
    }
}

#[tokio::test]
async fn self_mint_mode_policy_gates_exchange_login_and_refresh_before_mutation() {
    let user = busbar_kernel::governance::SELF_KEY_BINDING_MODE;
    let app = busbar_kernel::governance::SELF_KEY_BINDING_MODE_APP;
    for route in ["exchange", "login", "refresh"] {
        for (case, (block, role, allowed)) in [
            (None, None, true),
            (Some(vec![user]), None, true),
            (Some(vec![app]), None, false),
            (Some(vec![]), None, false),
            (None, Some(vec![app]), false),
        ]
        .into_iter()
        .enumerate()
        {
            if !isolated_native_case(format!("{route}-{case}")).await {
                continue;
            }
            let mut policy = serde_json::Map::new();
            if let Some(block) = block {
                policy.insert("binding_modes".into(), serde_json::json!(block));
            }
            if let Some(role) = role {
                policy.insert(
                    "mint_ceilings".into(),
                    serde_json::json!({ "eng": { "binding_modes": role } }),
                );
            }
            crate::dist_root_install::install();
            let library_path = crate::root::test_plugins::application_store_library();
            let module = crate::root::test_plugins::native_image(&library_path).name;
            let manifest = crate::root::test_plugins::native_manifest(
                "store",
                &library_path,
                crate::root::test_plugins::FIXTURE_PUBLISHER,
            );
            let library = std::fs::read(library_path).expect("the actual store library reads");
            let directory = plugins::scratch("auth-self-mint-mode-policy");
            let archive =
                plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
            std::fs::write(directory.join("store.tar.gz"), archive)
                .expect("stage the actual store archive");
            let settings = crate::root::test_plugins::application_store_settings(&directory);
            assert!(
                settings.is_object(),
                "the actual store settings are an object"
            );
            let verifier_module = crate::distribution::fixture_verifier::install(&directory);
            // The admin credential every deployment states (BUSBAR-3115): the first-party operator one.
            let operator = crate::root::test_plugins::bind_operator_with_plugins(
                &crate::root::test_plugins::trusted_config(&directory),
            );
            let operator_secret = directory.join("operator-token");
            std::fs::write(&operator_secret, "admintok")
                .expect("write the configured operator secret");
            let signing = directory.join("signing-key");
            std::fs::write(&signing, hex::encode([9u8; 32]))
                .expect("write the actual configured signing key");
            let deploy = busbar_kernel::config::deploy_from_deserializer(on_disk(&directory, serde_json::json!({
                "providers": {},
                "identity-providers": {
                    "corp": { "module": verifier_module, "settings": crate::distribution::fixture_verifier::settings("api://auth-self-groups") },
            (operator): { "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_secret) } }
                },
                "auth": {
                    "chain": ["corp"], "admin_auth": [operator], "signing_key": { "file": signing },
                    "key_ttl": "1h", "policy": policy,
                    "role_bindings": { "corp": { "eng": { "group": "team" } } }
                },
                "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
                "store": { "module": module, "settings": settings },
                "advanced": {  },
            })), &crate::root::boot::axis_test_grammar())
            .expect("the product deployment parses");
            let config = busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the product deployment resolves");
            let plugin_config = crate::root::test_plugins::trusted_config(&directory);
            let mut observed = None;
            let fresh = crate::root::test_plugins::provision_fresh_application_store_with_backend(
                &config,
                &plugin_config,
                &directory,
                |actual| {
                    let backend = Arc::new(ObservedBackend {
                        actual,
                        record_writes: std::sync::atomic::AtomicUsize::new(0),
                        transactions: std::sync::atomic::AtomicUsize::new(0),
                    });
                    observed = Some(backend.clone());
                    backend
                },
            )
            .await
            .expect("the actual Store is provisioned through its primitive observer");
            // Serving over this one admitted Store: the native data chain below opens through it.
            let serving = fresh.serving();
            let crate::root::min3_boot::fixture::Admitted {
                core: anchor,
                rules,
            } = fresh
                .initialize_unmarked(&config, &plugin_config)
                .await
                .expect("the actual Store bootstraps its config authority");
            let observed = observed.expect("the primitive observer was installed");
            let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
                .expect("the actual Store supports conditional config records");
            let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
                crate::root::test_plugins::plaintext_listeners(config),
                plugin_config,
                Some(overlay.clone()),
                Default::default(),
                Default::default(),
                (Some(directory.join(CONFIG_FILE)), None),
                None,
                &rules,
                Some(anchor),
                true,
            )
            .await
            .expect("the actual product builds the session deployment");
            limits.stage_boot();
            let _book = crate::root::boot::book(&app, &module).await.expect(
                "the actual Store binds rate-card history and usage recovery before activation",
            );
            limits.keep().await.expect("the product limits commit");
            if let Some(rotate) = rotate {
                rotate.await;
            }
            let (app, _native) = super::auth_admit_tests::with_native_data_warming(
                app,
                &busbar_kernel::config::resolve(&deploy, &Default::default())
                    .expect("the product deployment resolves"),
                serving,
                &["corp"],
                // The fixture verifier holds no fetched key set, so no instance is warmed.
                &[],
            )
            .await;
            let gov = app
                .governance
                .as_ref()
                .expect("the actual Store supplies governance")
                .clone();
            let (router, handle) =
                busbar_kernel::router::build_router_with_limits(app, 64 * 1024, 1, false);
            let before = handle.load();
            let overlay_before = overlay
                .read_bytes_async()
                .await
                .expect("the actual overlay reads before admission");
            let writes_before = observed
                .record_writes
                .load(std::sync::atomic::Ordering::SeqCst);
            let transactions_before = observed
                .transactions
                .load(std::sync::atomic::Ordering::SeqCst);
            let token = if route == "exchange" {
                let anonymous = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    tower::ServiceExt::oneshot(
                        router.clone(),
                        super::auth_admit_tests::charged(
                            axum::http::Request::builder()
                                .method("POST")
                                .uri("/auth/token")
                                .body(axum::body::Body::empty())
                                .unwrap(),
                        ),
                    ),
                )
                .await
                .expect("the actual anonymous exchange is bounded")
                .unwrap();
                assert_eq!(anonymous.status(), axum::http::StatusCode::UNAUTHORIZED);
                assert!(Arc::ptr_eq(&before, &handle.load()));
                assert!(gov.all_keys_async().await.unwrap().is_empty());
                assert_eq!(overlay.read_bytes_async().await.unwrap(), overlay_before);
                assert_eq!(
                    observed
                        .record_writes
                        .load(std::sync::atomic::Ordering::SeqCst),
                    writes_before
                );
                assert_eq!(
                    observed
                        .transactions
                        .load(std::sync::atomic::Ordering::SeqCst),
                    transactions_before
                );
                let credential = crate::distribution::fixture_verifier::structured_token_for(
                    "subject",
                    &["eng"],
                    "api://auth-self-groups",
                );
                let response = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    tower::ServiceExt::oneshot(
                        router,
                        super::auth_admit_tests::charged(
                            axum::http::Request::builder()
                                .method("POST")
                                .uri("/auth/token")
                                .header("authorization", format!("Bearer {credential}"))
                                .body(axum::body::Body::empty())
                                .unwrap(),
                        ),
                    ),
                )
                .await
                .expect("the actual exchange is bounded")
                .unwrap();
                let status = response.status();
                let body = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    axum::body::to_bytes(response.into_body(), 64 * 1024),
                )
                .await
                .expect("the actual exchange body is bounded")
                .unwrap();
                let body: json::Value = json::parse_value(&body).unwrap();
                if allowed {
                    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
                    Some(body["api_key"].as_str().expect("issued token").to_string())
                } else {
                    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
                    assert_eq!(
                        body["error"],
                        "BUSBAR-4062: the key this identity would mint is over the mint ceiling \
                         (auth.policy). See https://getbusbar.com/docs/1.6/errors/BUSBAR-4062"
                    );
                    assert!(body.get("api_key").is_none());
                    None
                }
            } else {
                let mut principal = busbar_kernel::auth::Principal::from_id(SUBJECT_PRINCIPAL);
                principal.roles = vec!["eng".to_string()];
                match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    busbar_kernel::auth::login::issue_self_key(
                        &before,
                        &handle,
                        "corp",
                        principal,
                        route == "refresh",
                    ),
                )
                .await
                .expect("the actual post-identity mint is bounded")
                {
                    busbar_kernel::auth::login::SelfKeyIssue::Issued { secret, .. } => {
                        assert!(allowed);
                        Some(secret.expose(&busbar_kernel::seal::lend()).clone())
                    }
                    busbar_kernel::auth::login::SelfKeyIssue::OverCeiling => {
                        assert!(!allowed);
                        None
                    }
                    _ => panic!("unexpected actual post-identity mint result"),
                }
            };
            if let Some(token) = token {
                let key = gov
                    .verify_token(&token, busbar_kernel::store::now(), None)
                    .unwrap();
                assert_eq!(key.binding_mode.as_deref(), Some(user));
                assert_eq!(key.group.as_deref(), Some(SUBJECT_GROUP));
                assert_eq!(gov.all_keys_async().await.unwrap().len(), 1);
                assert!(handle.load().groups_registry.contains_key(SUBJECT_GROUP));
                let persisted = overlay
                    .read_required_async()
                    .await
                    .expect("the real Store overlay reads")
                    .expect("the allowed mint persisted an actual overlay generation");
                assert_eq!(
                    persisted.groups[SUBJECT_GROUP].parent.as_deref(),
                    Some("team")
                );
            } else {
                assert!(
                    gov.all_keys_async().await.unwrap().is_empty(),
                    "no binding was written"
                );
                assert!(
                    Arc::ptr_eq(&before, &handle.load()),
                    "no group snapshot swap"
                );
                assert!(!before.groups_registry.contains_key(SUBJECT_GROUP));
                assert_eq!(
                    overlay.read_bytes_async().await.unwrap(),
                    overlay_before,
                    "no group overlay was persisted"
                );
                assert_eq!(
                    observed
                        .record_writes
                        .load(std::sync::atomic::Ordering::SeqCst),
                    writes_before,
                    "no Store overlay staging was attempted"
                );
                assert_eq!(
                    observed
                        .transactions
                        .load(std::sync::atomic::Ordering::SeqCst),
                    transactions_before,
                    "no Store conditional candidate was submitted"
                );
            }
        }
    }
}

/// One `POST /auth/token` to the served data listener at `base`, presenting the fixture token
/// `credential`: its status and JSON body.
async fn exchange_once(
    client: &reqwest::Client,
    base: &str,
    credential: &str,
) -> (axum::http::StatusCode, json::Value) {
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        client
            .post(format!("{base}/auth/token"))
            .bearer_auth(credential)
            .send(),
    )
    .await
    .expect("the actual exchange is bounded")
    .expect("the data listener answers the exchange");
    let status = axum::http::StatusCode::from_u16(response.status().as_u16())
        .expect("the exchange answers an HTTP status");
    let body = tokio::time::timeout(std::time::Duration::from_secs(10), response.bytes())
        .await
        .expect("the actual exchange body is bounded")
        .expect("the exchange body reads");
    (status, json::parse_value(&body[..]).unwrap())
}

/// Every `self_serve.mint` row of the admin audit log, once the pending rows are published.
async fn self_mint_rows() -> Vec<busbar_kernel::audit_ring::AuditEntry> {
    busbar_kernel::audit::auditlog::flush_pending()
        .await
        .expect("native audit publication");
    busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(
            0,
            busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES,
            Some("self_serve.mint"),
            None,
        )
        .into_iter()
        .collect()
}

/// A headless token-exchange self mint is audited as the hosted login's is: exactly one
/// `self_serve.mint` / applied row on `subject:<sub>`, under the subject, naming the token-exchange
/// path and never carrying the key. A refused headless mint still writes its rejected row, and no
/// applied one.
///
/// The deployment boots in the production order (`native_admin`) and every exchange goes to its
/// data listener: the first exchange provisions `user:<sub>` by publishing a new generation, and
/// that generation is prepared by the boot's native candidate factory, which installs its data
/// chain (`min3_admin_auth::install`) exactly as `main` wires it. A hand-built App whose rules carry
/// no factory publishes a generation with no data chain, and its next exchange is the one 401.
#[tokio::test]
async fn a_headless_self_mint_is_audited_applied_without_the_key_and_a_refusal_rejected() {
    if !isolated_native_case("headless-mint-audit".to_string()).await {
        return;
    }
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("auth-self-mint-audit");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    let verifier_module = crate::distribution::fixture_verifier::install(&directory);
    // The start stage over the staged images, then the operator's binding, as `main` runs them
    // before any configuration is read.
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let operator_secret = directory.join("operator-token");
    std::fs::write(&operator_secret, "admintok").expect("write the configured operator secret");
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([9u8; 32]))
        .expect("write the actual configured signing key");
    let mut document = json::json!({
        "providers": {},
        // The file a generation is rebuilt from states the plaintext test listener's acceptance.
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "identity-providers": {
            "corp": { "module": verifier_module, "settings": crate::distribution::fixture_verifier::settings("api://auth-self-groups") },
            (operator): { "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_secret) } }
        },
        "auth": {
            "chain": ["corp"], "admin_auth": [operator], "signing_key": { "file": signing },
            "key_ttl": "1h",
            "role_bindings": { "corp": { "eng": { "group": "team" } } }
        },
        "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    // Booted from its configuration file, as `main` boots: the exchange provisions the caller's
    // personal group by building a fresh generation over that file.
    document["plugins"] = crate::root::test_plugins::trusted_config_document(&directory);
    let config_path = directory.join(CONFIG_FILE);
    let providers_path = directory.join("providers.json");
    std::fs::write(
        &config_path,
        json::to_string(&document).expect("the document serializes"),
    )
    .expect("write the configuration file");
    std::fs::write(&providers_path, b"{}").expect("write the providers file");
    let served = Box::pin(crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path)),
    ))
    .await;
    let base = format!("http://{}", served.data_addr);
    let client = reqwest::Client::new();
    let booted = served.current();
    assert!(
        booted.native_data.is_some(),
        "precondition: the boot installs the configured data chain"
    );
    let subject = format!("subject:{SUBJECT_PRINCIPAL}");

    // (1) A successful headless exchange: one applied row on the subject, without the key.
    let first = crate::distribution::fixture_verifier::structured_token_with_claims(
        "subject",
        &["eng"],
        "api://auth-self-groups",
        json::json!({ "jti": "headless-mint-audit-1" }),
    );
    let (status, body) = exchange_once(&client, &base, &first).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    // The mint provisioned `user:<sub>` by publishing a new generation, prepared as every
    // production generation is: with its own data chain installed.
    let provisioned = served.current();
    assert!(
        !Arc::ptr_eq(&booted, &provisioned),
        "the first exchange's provision publishes a new generation"
    );
    assert!(
        provisioned.native_data.is_some(),
        "the provisioned generation carries its data chain"
    );
    let api_key = body["api_key"]
        .as_str()
        .expect("the exchange issues a key")
        .to_string();
    let key_id = body["key_id"]
        .as_str()
        .expect("the exchange names the key")
        .to_string();
    let rows = self_mint_rows().await;
    let applied: Vec<_> = rows
        .iter()
        .filter(|row| row.outcome == busbar_kernel::audit_ring::OUTCOME_APPLIED)
        .collect();
    assert_eq!(
        applied.len(),
        1,
        "a successful headless mint writes exactly one applied row: {rows:?}"
    );
    let row = applied[0];
    assert_eq!(row.resource, subject, "{row:?}");
    assert_eq!(row.principal, SUBJECT_PRINCIPAL, "{row:?}");
    assert!(
        row.message.contains("issued") && row.message.contains("/auth/token"),
        "the row names the token-exchange path: {row:?}"
    );
    assert!(
        !row.message.contains("login:"),
        "a headless mint is not a hosted login: {row:?}"
    );
    assert!(
        !format!("{row:?}").contains(&api_key),
        "the row never carries the key: {row:?}"
    );
    assert!(
        rows.iter()
            .all(|row| row.outcome != busbar_kernel::audit_ring::OUTCOME_REJECTED),
        "an issued key writes no rejected row: {rows:?}"
    );

    // (2) An admin disables the key: the next headless exchange is refused, and audited rejected.
    let gov = provisioned
        .governance
        .as_ref()
        .expect("the actual Store supplies governance")
        .clone();
    gov.update_key_outcome_async(&key_id, Some(false), None)
        .await
        .expect("the disable commits")
        .expect("the key exists");
    let second = crate::distribution::fixture_verifier::structured_token_with_claims(
        "subject",
        &["eng"],
        "api://auth-self-groups",
        json::json!({ "jti": "headless-mint-audit-2" }),
    );
    let (status, body) = exchange_once(&client, &base, &second).await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
    assert!(body.get("api_key").is_none(), "a refusal issues no key");
    let rows = self_mint_rows().await;
    let rejected = format!("key:{key_id}#disabled");
    assert_eq!(
        rows.iter()
            .filter(
                |row| row.outcome == busbar_kernel::audit_ring::OUTCOME_REJECTED
                    && row.resource == rejected
            )
            .count(),
        1,
        "the refused headless mint writes its rejected row: {rows:?}"
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row.outcome == busbar_kernel::audit_ring::OUTCOME_APPLIED)
            .count(),
        1,
        "a refusal writes no applied row: {rows:?}"
    );
    assert!(
        rows.iter()
            .all(|row| !format!("{row:?}").contains(&api_key)),
        "no row carries the key: {rows:?}"
    );
    served.stop().await;
}

/// PROM-47a780abf8e6b4f1 (docs/configuration.md `auth.key_ttl`: default `90d`, "the lifetime of a
/// key minted by the self-serve token exchange"): a deployment that writes no `auth.key_ttl` builds
/// its generation with the 90-day self-key lifetime, and the key its exchange mints expires exactly
/// 7 776 000 seconds after it is minted. The deployment is the exchange fixture above with its
/// `key_ttl` line removed.
#[tokio::test]
async fn an_omitted_key_ttl_mints_a_self_serve_key_that_expires_after_90_days() {
    const NINETY_DAYS: u64 = 90 * 86_400;
    assert_eq!(NINETY_DAYS, 7_776_000);
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("auth-self-default-key-ttl");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let verifier_module = crate::distribution::fixture_verifier::install(&directory);
    // The admin credential every deployment states (BUSBAR-3115): the first-party operator one.
    let operator = crate::root::test_plugins::bind_operator_with_plugins(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let operator_secret = directory.join("operator-token");
    std::fs::write(&operator_secret, "admintok").expect("write the configured operator secret");
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([9u8; 32]))
        .expect("write the actual configured signing key");
    let deploy = busbar_kernel::config::deploy_from_deserializer(on_disk(&directory, serde_json::json!({
        "providers": {},
        "identity-providers": {
            "corp": { "module": verifier_module, "settings": crate::distribution::fixture_verifier::settings("api://auth-self-groups") },
            (operator): { "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_secret) } }
        },
        "auth": {
            "chain": ["corp"], "admin_auth": [operator], "signing_key": { "file": signing },
            "role_bindings": { "corp": { "eng": { "group": "team" } } }
        },
        "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    })), &crate::root::boot::axis_test_grammar())
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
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
        (Some(directory.join(CONFIG_FILE)), None),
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
        .expect("the actual Store binds rate-card history and usage recovery before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store supplies governance")
        .clone();
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(app));
    assert_eq!(
        handle.load().self_key_ttl_secs,
        NINETY_DAYS,
        "an omitted auth.key_ttl resolves to 90 days"
    );

    let mut principal = busbar_kernel::auth::Principal::from_id("sam");
    principal.roles = vec!["eng".to_string()];
    let before = handle.load();
    let minted_from = busbar_kernel::store::now();
    let issued = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        busbar_kernel::auth::login::issue_self_key(&before, &handle, "corp", principal, false),
    )
    .await
    .expect("the self-serve mint completes within ten seconds");
    let minted_until = busbar_kernel::store::now();
    let secret = match issued {
        busbar_kernel::auth::login::SelfKeyIssue::Issued { secret, .. } => secret,
        _ => panic!("the exchange issues a key"),
    };
    // The key's lifetime as its token states it: it is honoured one second before 90 days after the
    // mint and refused (expired) one second after it.
    let seal = busbar_kernel::seal::lend();
    let token = secret.expose(&seal);
    assert!(
        gov.verify_token(token, minted_from + NINETY_DAYS - 1, None)
            .is_some(),
        "the self-serve key still verifies just before 90 days have passed"
    );
    assert!(
        gov.verify_token(token, minted_until + NINETY_DAYS + 1, None)
            .is_none(),
        "the self-serve key is expired just after 90 days have passed"
    );
}
