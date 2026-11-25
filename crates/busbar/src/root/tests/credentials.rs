// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::services::CredentialRead;
use busbar_kernel::governance::{GovState, NewKeySpec};
use busbar_kernel::issued::{CredentialIssued, IssuedCredentials};

use super::AppCredentials;

fn signed_kind() -> String {
    const FROZEN_SIGNED_CREDENTIAL_KIND: &str = "sigv4";
    FROZEN_SIGNED_CREDENTIAL_KIND.to_string()
}

async fn gov_with_key(name: &str) -> (Arc<GovState>, String, String) {
    let gov = Arc::new(
        GovState::new_with_core(crate::root::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let spec = NewKeySpec {
        name: name.to_string(),
        ..Default::default()
    };
    gov.set_signing_key(Some(
        busbar_kernel::governance::signing::TokenSigner::from_secret_bytes(
            &[9u8; 32],
            busbar_kernel::governance::signing::DEFAULT_KID,
        ),
    ));
    let shape = busbar_contract::auth_calls::IssuedShape {
        id_prefix: "AKIA".into(),
        id_len: 20,
        id_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".into(),
        secret_len: 40,
        secret_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".into(),
    };
    let (_key, _bearer, id, secret) = gov
        .mint_signed_with_credential_async(
            spec,
            4_000_000_000,
            busbar_kernel::store::now(),
            &signed_kind(),
            &shape,
        )
        .await
        .unwrap();
    let secret = secret.expose(&busbar_kernel::seal::lend()).clone();
    (gov, id, secret)
}

#[tokio::test]
async fn each_app_generation_constructs_its_own_credential_read() {
    let (first, old_id, old_secret) = gov_with_key("first").await;
    let (second, new_id, new_secret) = gov_with_key("second").await;
    let kind = signed_kind();
    let handle = Arc::new(busbar_kernel::state::AppHandle::new({
        crate::dist_root_install::install();
        let module = crate::root::test_plugins::linked_store_module();
        let settings: json::Value = json::parse_value(
            std::env::var("BUSBAR_GOVERNANCE_TEST_STORE_SETTINGS")
                .unwrap_or_else(|_| "{}".into())
                .as_bytes(),
        )
        .unwrap();
        // 1.6.0 always needs an admin credential: bind the linked operator before the read.
        crate::root::test_plugins::bind_operator();
        let deploy = busbar_kernel::config::deploy_from_deserializer(
            &json::json!({
                "providers": {}, "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
                "store": {"module": module, "settings": settings},
                "advanced": {}
            }),
            &crate::root::boot::axis_test_grammar(),
        )
        .unwrap();
        let config = busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap();
        let rules = Arc::new(crate::root::door_steps::Rules::default())
            as Arc<dyn busbar_kernel::appbuild::RootRules>;
        let (mut app, rotate, limits) = crate::root::real_store::build_app(
            crate::root::test_plugins::plaintext_listeners(config),
            Default::default(),
            None,
            Default::default(),
            Default::default(),
            (None, None),
            None,
            &rules,
        )
        .await
        .expect("the production root builds the credential generation");
        limits.stage_boot();
        let _ = crate::root::kernel::ROOT_RATE_CARD.keep_in_store(
            app.governance
                .as_ref()
                .expect("the actual deployment configured governance")
                .core_store_handle()
                .expect("the actual configured Store exposes its rate-history slots"),
            123,
        );
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the actual configured Store boots its rate history");
        limits.keep().await.unwrap();
        if let Some(rotate) = rotate {
            rotate.await;
        }
        app.governance = Some(first);
        Arc::new(app)
    }));
    let creds = AppCredentials::new(handle.load().governance.clone());
    let (s, live) = creds.read(&kind, &old_id);
    assert_eq!(
        (s.expose(&busbar_kernel::seal::lend()).as_str(), live),
        (old_secret.as_str(), true)
    );
    handle
        .swap({
            crate::dist_root_install::install();
            let module = crate::root::test_plugins::linked_store_module();
            let settings: json::Value = json::parse_value(
                std::env::var("BUSBAR_GOVERNANCE_TEST_STORE_SETTINGS")
                    .unwrap_or_else(|_| "{}".into())
                    .as_bytes(),
            )
            .unwrap();
            // 1.6.0 always needs an admin credential: bind the linked operator before the read.
            crate::root::test_plugins::bind_operator();
            let deploy = busbar_kernel::config::deploy_from_deserializer(
                &json::json!({
                    "providers": {}, "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
                    "store": {"module": module, "settings": settings},
                    "advanced": {}
                }),
                &crate::root::boot::axis_test_grammar(),
            )
            .unwrap();
            let config = busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap();
            let rules = Arc::new(crate::root::door_steps::Rules::default())
                as Arc<dyn busbar_kernel::appbuild::RootRules>;
            let (mut app, rotate, limits) = crate::root::real_store::build_app(
                crate::root::test_plugins::plaintext_listeners(config),
                Default::default(),
                None,
                Default::default(),
                Default::default(),
                (None, None),
                None,
                &rules,
            )
            .await
            .expect("the production root builds the credential generation");
            limits.stage_boot();
            let _ = crate::root::kernel::ROOT_RATE_CARD.keep_in_store(
                app.governance
                    .as_ref()
                    .expect("the actual deployment configured governance")
                    .core_store_handle()
                    .expect("the actual configured Store exposes its rate-history slots"),
                123,
            );
            crate::root::kernel::ROOT_RATE_CARD
                .boot_in_store(None)
                .await
                .expect("the actual configured Store boots its rate history");
            limits.keep().await.unwrap();
            if let Some(rotate) = rotate {
                rotate.await;
            }
            app.governance = Some(second);
            Arc::new(app)
        })
        .await;
    let current = AppCredentials::new(handle.load().governance.clone());
    let (s, live) = current.read(&kind, &new_id);
    assert_eq!(
        (s.expose(&busbar_kernel::seal::lend()).as_str(), live),
        (new_secret.as_str(), true)
    );
    let (s, live) = current.read(&kind, &old_id);
    assert_eq!(
        (s.expose(&busbar_kernel::seal::lend()).as_str(), live),
        ("", false),
        "a removed id is no longer live"
    );
}

#[tokio::test]
async fn a_generation_credential_source_retains_exact_governance_custody() {
    let (first, old_id, old_secret) = gov_with_key("retained-generation").await;
    let (second, new_id, new_secret) = gov_with_key("next-generation").await;
    let retained = AppCredentials::new(Some(first));
    let current = AppCredentials::new(Some(second));
    let kind = signed_kind();
    let (old, live) = retained.read(&kind, &old_id);
    assert_eq!(
        (old.expose(&busbar_kernel::seal::lend()).as_str(), live),
        (old_secret.as_str(), true)
    );
    let (new, live) = current.read(&kind, &new_id);
    assert_eq!(
        (new.expose(&busbar_kernel::seal::lend()).as_str(), live),
        (new_secret.as_str(), true)
    );
    assert!(
        !current.read(&kind, &old_id).1,
        "new generation cannot read old custody"
    );
    assert!(
        !retained.read(&kind, &new_id).1,
        "retained generation cannot read new custody"
    );
    let absent = AppCredentials::new(None);
    assert!(!absent.installed());
    assert!(!absent.read(&kind, &old_id).1);
}

/// One production-built generation whose governance is `gov`.
async fn generation(gov: Arc<GovState>) -> Arc<busbar_kernel::state::App> {
    crate::dist_root_install::install();
    let module = crate::root::test_plugins::linked_store_module();
    let settings: json::Value = json::parse_value(
        std::env::var("BUSBAR_GOVERNANCE_TEST_STORE_SETTINGS")
            .unwrap_or_else(|_| "{}".into())
            .as_bytes(),
    )
    .unwrap();
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        &json::json!({
            "providers": {}, "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": {"module": module, "settings": settings},
            "advanced": {}
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .unwrap();
    let config = busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap();
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (mut app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the production root builds the credential generation");
    limits.stage_boot();
    let _ = crate::root::kernel::ROOT_RATE_CARD.keep_in_store(
        app.governance
            .as_ref()
            .expect("the actual deployment configured governance")
            .core_store_handle()
            .expect("the actual configured Store exposes its rate-history slots"),
        123,
    );
    crate::root::kernel::ROOT_RATE_CARD
        .boot_in_store(None)
        .await
        .expect("the actual configured Store boots its rate history");
    limits.keep().await.unwrap();
    if let Some(rotate) = rotate {
        rotate.await;
    }
    app.governance = Some(gov);
    Arc::new(app)
}

/// The reserved runtime id of the one auth instance these lookups are granted to.
const GRANTED_AUTH: u64 = 41;

fn grant(kind: &str) -> BTreeMap<u64, BTreeSet<Box<str>>> {
    BTreeMap::from([(GRANTED_AUTH, BTreeSet::from([Box::<str>::from(kind)]))])
}

/// Carried from the retired `records.secret` host call onto the LIVE credential custody lookup
/// (the auth ISSUED_WANTED read, `CredentialIssued` over `AppCredentials`, as `min3_admin_auth`
/// wires it): absent custody answers no secret and grants nothing even to a granted instance,
/// and complete custody keeps answering after its generation is dropped without keeping that
/// generation alive.
#[tokio::test]
async fn the_issued_lookup_refuses_absent_custody_and_retains_no_app_owner() {
    let (gov, id, secret) = gov_with_key("late").await;
    let kind = signed_kind();
    let absent = Arc::new(AppCredentials::new(None));
    let refused = CredentialIssued::new(absent.clone(), grant(&kind));
    assert!(!absent.installed(), "no custody is installed");
    assert!(
        !refused.granted(GRANTED_AUTH, &kind),
        "absent custody admits no issued owner"
    );
    assert!(
        refused.lookup(GRANTED_AUTH, &kind, &id).await.is_empty(),
        "absent custody answers no secret, even to a granted instance"
    );

    let handle = Arc::new(busbar_kernel::state::AppHandle::new(generation(gov).await));
    let installed = Arc::new(AppCredentials::new(handle.load().governance.clone()));
    assert!(installed.installed());
    let current = CredentialIssued::new(installed, grant(&kind));
    assert!(current.granted(GRANTED_AUTH, &kind));
    assert_eq!(
        &*current.lookup(GRANTED_AUTH, &kind, &id).await,
        secret.as_bytes()
    );
    let owner = Arc::downgrade(&handle);
    drop(handle);
    assert!(
        owner.upgrade().is_none(),
        "the credential custody lookup cannot keep its owner alive"
    );
    assert_eq!(
        &*current.lookup(GRANTED_AUTH, &kind, &id).await,
        secret.as_bytes(),
        "custody outlives the dropped generation it was read from"
    );
    assert!(!absent.installed(), "absence is permanent for its owner");
    assert!(
        refused.lookup(GRANTED_AUTH, &kind, &id).await.is_empty(),
        "absent custody stays refused after another generation installs"
    );
}

/// Designer 2A-sec-A 16:17 binding 1 and 2A-sec 21:45 (root reload test): a reload, run as an admin
/// apply runs it (one configuration transaction over the serving App, the candidate built over
/// it), whose document removes `auth.signing_key` while a credential sealed under it rests in the
/// store, is refused with BUSBAR-8040: the serving generation is unchanged and the sealed
/// credential still opens.
#[tokio::test]
async fn a_reload_removing_the_signing_key_over_sealed_state_is_refused_and_changes_nothing() {
    use crate::root::test_plugins as plugins;
    use busbar_kernel::config::transaction::{config_reload_transaction, Outcome, TxnError};
    use std::sync::atomic::Ordering;

    crate::dist_root_install::install();
    let library_path = plugins::application_store_library();
    let manifest = plugins::native_manifest("store", &library_path, plugins::FIXTURE_PUBLISHER);
    let module = manifest.name.clone();
    let library = std::fs::read(&library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "signing-key-reload-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([9u8; 32])).expect("write the configured signing key");
    let signing = signing
        .to_str()
        .expect("the scratch path is UTF-8")
        .to_owned();
    let operator = plugins::bind_operator();
    let settings = plugins::application_store_settings(&directory);
    let document = |auth: json::Value| {
        json::json!({
            "providers": {},
            "auth": auth,
            "identity-providers": plugins::operator_identity_providers(),
            "store": { "module": module.clone(), "settings": settings.clone() },
            "advanced": {},
        })
    };
    let resolve = |document: &json::Value| {
        let deploy = busbar_kernel::config::deploy_from_deserializer(
            document,
            &crate::root::boot::axis_test_grammar(),
        )
        .expect("the deployment parses");
        busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the deployment resolves")
    };
    let keyed = document(json::json!({
        "chain": [], "admin_auth": [operator], "signing_key": { "file": signing },
    }));
    let keyless = document(json::json!({ "chain": [], "admin_auth": [operator] }));
    let plugin_config = plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;

    // Boot with the signing key, then seal a credential under the at-rest key derived from it.
    let (app, rotate, limits) = crate::root::real_store::build_app(
        resolve(&keyed),
        plugin_config.clone(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the keyed deployment boots");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds the boot rate history before activation");
    limits.keep().await.expect("the boot limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let gov = app
        .governance
        .clone()
        .expect("the deployment has governance");
    let shape = busbar_contract::auth_calls::IssuedShape {
        id_prefix: "AKIA".into(),
        id_len: 20,
        id_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".into(),
        secret_len: 40,
        secret_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".into(),
    };
    let (_key, _bearer, id, secret) = gov
        .mint_signed_with_credential_async(
            NewKeySpec {
                name: "sealed".to_string(),
                ..Default::default()
            },
            4_000_000_000,
            busbar_kernel::store::now(),
            &signed_kind(),
            &shape,
        )
        .await
        .expect("a recoverable credential is minted and sealed");
    let secret = secret.expose(&busbar_kernel::seal::lend()).clone();
    let marked = busbar_kernel::governance::at_rest::marker::AtRestMarker::new(
        gov.core_store_handle().expect("the governance Store"),
    )
    .expect("the marker opens")
    .marked()
    .await
    .expect("the marker reads");
    assert!(!marked.is_empty(), "the store's sealed state is marked");

    // The reload that removes the key, as an admin apply runs it.
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(Arc::new(app)));
    let before = handle.load();
    let generation = before.config_generation.load(Ordering::Acquire);
    let refused: Result<Arc<busbar_kernel::state::App>, TxnError> =
        config_reload_transaction(&handle, |txn| {
            let current = Arc::clone(txn.app());
            let cfg = plugins::plaintext_listeners(resolve(&keyless));
            let plugin_cfg = plugin_config.clone();
            let rules =
                crate::root::min3_boot::fixture::carry(current.root_rules.clone(), rules.clone());
            Ok(txn.store_write_async(async move {
                let core = current
                    .governance
                    .as_ref()
                    .ok_or_else(|| TxnError::Validation("no governance".into()))?
                    .core_store_handle()
                    .map_err(|error| TxnError::Validation(error.to_string()))?;
                let (next, _rotation, limits) =
                    busbar_kernel::appbuild::build_app_from_config_with_store(
                        cfg,
                        plugin_cfg,
                        None,
                        Default::default(),
                        Default::default(),
                        (None, None),
                        Some(&*current),
                        &rules,
                        Some(core),
                        false,
                    )
                    .await
                    .map_err(TxnError::Validation)?;
                let next = Arc::new(next);
                let value = Arc::clone(&next);
                Ok(Outcome::commit_rates_async_then(
                    next,
                    async { Ok(()) },
                    limits,
                    "signing-key-reload-proof".to_owned(),
                    async move { Ok(Outcome::Value(value)) },
                ))
            }))
        })
        .await;
    assert!(
        matches!(&refused, Err(TxnError::Validation(message)) if message.contains("BUSBAR-8040")),
        "removing the key sealed state rests on is refused with BUSBAR-8040: {:?}",
        refused.as_ref().map(|_| ())
    );
    let live = handle.load();
    assert!(
        Arc::ptr_eq(&live, &before),
        "the refused reload publishes nothing"
    );
    assert_eq!(
        live.config_generation.load(Ordering::Acquire),
        generation,
        "the serving generation is unchanged"
    );
    let (opened, ok) = AppCredentials::new(live.governance.clone()).read(&signed_kind(), &id);
    assert_eq!(
        (opened.expose(&busbar_kernel::seal::lend()).as_str(), ok),
        (secret.as_str(), true),
        "the sealed credential still opens under the running key"
    );
}
