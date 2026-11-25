// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use crate::root::test_plugins as plugins;
use axum::http::StatusCode;
use busbar_contract::json;
use busbar_contract::json::JsonValueTrait as _;
use busbar_contract::persistence::*;
use busbar_contract::records::*;
use busbar_kernel::governance::at_rest::{self, AtRestKeys};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
#[tokio::test]
async fn unchanged_admin_reload_retries_at_rest_maintenance_after_store_recovery() {
    const CHILD: &str = "BUSBAR_ADMIN_REWRAP_CHILD";
    const WITNESS: &str = "actual root overlay refusal assertions completed";
    if std::env::var_os(CHILD).is_none() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let name = std::thread::current()
            .name()
            .expect("the test runner names its test thread")
            .to_string();
        for failure in ["listing", "rewrap"] {
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CHILD, failure)
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .expect("start the isolated actual-root test"),
            );
            let until = Instant::now() + Duration::from_secs(60);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    use std::io::Read;
                    let mut output = String::new();
                    child
                        .0
                        .stdout
                        .take()
                        .unwrap()
                        .read_to_string(&mut output)
                        .unwrap();
                    if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output) {
                        break;
                    }
                    assert!(
                        status.success()
                            && output.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
                        "the actual-root usage witness failed: {status}: {output}"
                    );
                    assert!(
                        output.contains(&format!("{WITNESS} {failure}")),
                        "the exact child did not complete its assertions: {output}"
                    );
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "the actual-root usage witness timed out"
                );
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
        return;
    }
    let selected = std::env::var(CHILD).expect("exact maintenance scenario");
    assert!(matches!(selected.as_str(), "listing" | "rewrap"));
    for failure in ["listing", "rewrap"]
        .into_iter()
        .filter(|failure| *failure == selected)
    {
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch("admin-store-overlay");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = crate::root::test_plugins::application_store_settings(&directory);
        assert!(
            settings.is_object(),
            "the actual store settings are an object"
        );
        let plugin_config = crate::root::test_plugins::trusted_config(&directory);
        let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
        let document = json::json!({
            "providers": {},
            "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture listener"},
            "admin_listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture listener"},
            "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
            "auth": { "chain": ["anonymous"], "admin_auth": [operator] },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        });
        // Faults decorate the boot's admitted Store, so native listeners, reloads and
        // credential maintenance all use the same backend and its original custody.
        let captured = Arc::new(std::sync::OnceLock::new());
        let capture = Arc::clone(&captured);
        let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
            crate::distribution::rig::native_admin::AdminServing::new(
                document.clone(),
                plugin_config,
            )
            .without_book()
            .decorate_store(move |backend| {
                let store = RewrapStore::new(backend);
                capture
                    .set(Arc::clone(&store))
                    .unwrap_or_else(|_| panic!("the deployment opens its Store once"));
                store
            }),
        )
        .await;
        let store = captured
            .get()
            .expect("the admitted Store was decorated")
            .clone();
        let core = prepared.core();
        let boot_calls = app
            .governance
            .as_ref()
            .expect("actual governance")
            .core_store_handle()
            .expect("actual boot Store calls");
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(boot_calls, 101)
            .expect("native rate history binding");
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the actual rate history boots before rates are committed");
        let dir = directory.clone();
        let config_path = dir.join("config.yaml");
        let providers_path = dir.join("providers.yaml");
        let signing_path = dir.join("signing.key");
        std::fs::write(&signing_path, [4_u8; 32]).unwrap();
        let mut disk = document.clone();
        disk["plugins"] = plugins::config_document(&app.plugins_cfg);
        disk["auth"]["signing_key"] = json::json!({"file": signing_path});
        std::fs::write(
            &config_path,
            busbar_contract::yaml::to_string(&disk).unwrap(),
        )
        .unwrap();
        std::fs::write(&providers_path, "{}\n").unwrap();
        core.identity()
            .put_key(&VirtualKey {
                id: "rewrap-owner".into(),
                generation_hash: "binding:rewrap-owner:0".into(),
                enabled: true,
                ..Default::default()
            })
            .await
            .unwrap();
        let meta = CredentialMeta {
            id: "rewrap-credential".into(),
            key_id: "rewrap-owner".into(),
            kind: app
                .auth
                .issued_shapes()
                .kinds()
                .next()
                .expect("the actual linked credential reader declares the recoverable kind")
                .to_owned(),
            slot: 0,
            public_id: "rewrap-public".into(),
            secret_form: SecretForm::Recoverable,
            created_at: 0,
            updated_at: 0,
            expires_at: None,
            revoked_at: None,
            revoke_reason: None,
            revision: 0,
        };
        core.identity()
            .put_credential(&CredentialSecret {
                secret: "v1:plain:recoverable-test-secret".into(),
                meta,
            })
            .await
            .unwrap();
        // Seed the durable plaintext before startup hydration and native serving.
        // The first reload must commit even when its maintenance cannot wrap it.
        let boot_calls = app
            .governance
            .as_ref()
            .expect("actual governance")
            .core_store_handle()
            .expect("actual boot Store calls");
        assert!(
            Arc::ptr_eq(&boot_calls, &core),
            "the boot App retains its admitted CoreStore"
        );
        assert!(
            crate::root::kernel::ROOT_RATE_CARD
                .rate_card_store()
                .expect("the original native price owner remains loaded")
                .is_bound_to(&boot_calls),
            "reload retains the same native price owner"
        );
        app.config_path = Some(config_path);
        app.providers_path = Some(providers_path);
        let gov = app.governance.as_ref().unwrap().clone();
        assert!(crate::root::kernel::ROOT_RATE_CARD
            .rate_card_store()
            .expect("the actual native price history remains loaded")
            .is_bound_to(&core));
        let overlay_faults = store.clone();
        let served = prepared.serve(app).await;
        let (addr, server, kept) = served.into_parts();
        let handle = kept.handle();
        let client = crate::root::test_plugins::operator_client();
        store
            .fail_listing
            .store(failure == "listing", Ordering::SeqCst);
        store
            .deny_rewrap
            .store(failure == "rewrap", Ordering::SeqCst);
        let first = client
            .post(format!("http://{addr}/api/v1/admin/config/reload"))
            .send()
            .await
            .unwrap();
        let first_status = first.status();
        let first_body = first.text().await.unwrap_or_default();
        assert_eq!(
            first_status,
            StatusCode::OK,
            "{failure}: first reload commits even with maintenance debt: {first_body}"
        );
        // The reply has completed its failed maintenance pass. Allow an independent
        // identity read to inspect the retained ciphertext before retrying reload.
        store.fail_listing.store(false, Ordering::SeqCst);
        let pending = core
            .identity()
            .list_credentials_since(0)
            .await
            .unwrap()
            .remove(0);
        assert!(at_rest::is_plain(&pending.secret));
        let current_keys = AtRestKeys::from_signing_secret(&[4_u8; 32]);
        assert_eq!(
            at_rest::open(Some(&current_keys), &pending.meta, &pending.secret).as_deref(),
            Some("recoverable-test-secret")
        );
        let calls = store.listings.load(Ordering::SeqCst);
        store.fail_listing.store(false, Ordering::SeqCst);
        store.deny_rewrap.store(false, Ordering::SeqCst);
        let second = client
            .post(format!("http://{addr}/api/v1/admin/config/reload"))
            .send()
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::OK, "{failure}: retry reload");
        assert!(
            store.listings.load(Ordering::SeqCst) > calls,
            "{failure}: unchanged kids must still retry the Store"
        );
        let sealed = core
            .identity()
            .list_credentials_since(0)
            .await
            .unwrap()
            .remove(0);
        assert_eq!(
            at_rest::sealed_kid(&sealed.secret),
            Some(current_keys.kid())
        );
        assert_eq!(
            at_rest::open(Some(&current_keys), &sealed.meta, &sealed.secret).as_deref(),
            Some("recoverable-test-secret")
        );

        // Replacing the key the sealed credential rests on, without naming it as previous, is
        // refused before anything is installed or persisted (BUSBAR-8040): the serving
        // generation and the at-rest keys stay, and no maintenance runs.
        std::fs::write(&signing_path, [5_u8; 32]).unwrap();
        let before = handle.load();
        let calls = store.listings.load(Ordering::SeqCst);
        let replaced = client
            .put(format!("http://{addr}/api/v1/admin/config/settings"))
            .json(&json::json!({"limits": {"request_body_max_bytes": 5000123}}))
            .send()
            .await
            .unwrap();
        assert!(!replaced.status().is_success());
        let replaced_text = replaced.text().await.unwrap();
        assert!(
            replaced_text.contains("BUSBAR-8040 signing-key-in-use"),
            "{replaced_text}"
        );
        assert!(Arc::ptr_eq(&before, &handle.load()));
        assert_eq!(
            store.listings.load(Ordering::SeqCst),
            calls,
            "a refused key replacement does not run credential maintenance"
        );

        // A documented rotation (the new key as auth.signing_key, the old one first in
        // auth.signing_keys_verify_only) is admitted, so its commit reaches the overlay write.
        let previous_path = dir.join("previous.key");
        std::fs::write(&previous_path, [4_u8; 32]).unwrap();
        disk["auth"]["signing_keys_verify_only"] = json::json!([{"file": previous_path}]);
        std::fs::write(
            dir.join("config.yaml"),
            busbar_contract::yaml::to_string(&disk).unwrap(),
        )
        .unwrap();
        overlay_faults.fail_writes.store(true, Ordering::SeqCst);
        let rejected = client
            .put(format!("http://{addr}/api/v1/admin/config/settings"))
            .json(&json::json!({"limits": {"request_body_max_bytes": 5000123}}))
            .send()
            .await
            .unwrap();
        assert!(!rejected.status().is_success());
        let rejected_body = rejected.bytes().await.unwrap();
        let rejected_text = std::str::from_utf8(&rejected_body).unwrap();
        assert!(
            rejected_text.contains("persistence to the overlay was not confirmed"),
            "{rejected_text}"
        );
        assert!(Arc::ptr_eq(&before, &handle.load()));

        assert!(!gov.set_at_rest_keys(Some(AtRestKeys::from_signing_secret(&[4_u8; 32]))));
        assert_eq!(
            store.listings.load(Ordering::SeqCst),
            calls,
            "rejected commit does not run credential maintenance"
        );
        server.abort();
        let _ = std::fs::remove_dir_all(dir);
    }
    println!("{WITNESS} {selected}");
}
/// The raw key prefix of the identity's credential revision index (`keys::framed(b'R',
/// &[b"C"])`): the listing the at-rest maintenance pass reads (`list_credentials_since`, its only
/// caller `GovState::rewrap_credentials_async`). The identity snapshot every refresh reads (the
/// boot and reload refresh, and the revocation list's re-sync once a `REVOCATION_SYNC_TTL_SECS`
/// window, which can land in any window of this test) scans `K`, `C`, `D` and `T`, never this.
const CREDENTIAL_REVISION_INDEX: &[u8] = &[b'R', 0, 0, 0, 1, b'C'];
// Faults affect only native operations owned by the selected maintenance path.
// Core continues to own credential interpretation, CAS and ciphertext custody.
struct RewrapStore {
    actual: Arc<dyn PersistenceBackend>,
    /// The at-rest maintenance pass's own credential listings ([`CREDENTIAL_REVISION_INDEX`]).
    listings: AtomicUsize,
    fail_listing: AtomicBool,
    deny_rewrap: AtomicBool,
    fail_writes: AtomicBool,
}
impl RewrapStore {
    fn new(actual: Arc<dyn PersistenceBackend>) -> Arc<Self> {
        Arc::new(Self {
            actual,
            listings: AtomicUsize::new(0),
            fail_listing: AtomicBool::new(false),
            deny_rewrap: AtomicBool::new(false),
            fail_writes: AtomicBool::new(false),
        })
    }
}
impl PersistenceBackend for RewrapStore {
    fn info(&self) -> BackendInfo {
        self.actual.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.actual.clock(dataset)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.actual.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            if request.namespace == busbar_kernel::governance::persistence::identity::NAMESPACE {
                if request.prefix == CREDENTIAL_REVISION_INDEX {
                    self.listings.fetch_add(1, Ordering::SeqCst);
                }
                if self.fail_listing.load(Ordering::SeqCst) {
                    return Err(Failure::Unavailable);
                }
            }
            self.actual.scan(request).await
        })
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            for mutation in &candidate.candidate().mutations {
                let address = match mutation {
                    Mutation::Put { address, .. } | Mutation::Delete(address) => address,
                    Mutation::DeleteRange { .. } => continue,
                };
                if self.deny_rewrap.load(Ordering::SeqCst)
                    && address.namespace
                        == busbar_kernel::governance::persistence::identity::CONFIDENTIAL.0
                {
                    return Err(Failure::Refused);
                }
                if self.fail_writes.load(Ordering::SeqCst)
                    && address
                        .key
                        .windows(b"busbar.config.overlay.v1".len())
                        .any(|part| part == b"busbar.config.overlay.v1")
                {
                    return Err(Failure::Refused);
                }
            }
            self.actual.commit(candidate, key).await
        })
    }
}
