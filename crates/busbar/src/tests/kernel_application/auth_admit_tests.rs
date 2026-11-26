// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A line session's admission (BA-F-9): judged by the deployment's data chain
//! (`App::native_data`, `NativeChain` over its built-in members, as root installs it), exactly as a
//! plane's principal route judges a request. Never wider than HTTP: the open relay's principal
//! earns only what `role_bindings.anonymous` grants, and a deployment with no data chain admits
//! no session.

use busbar_contract::json::JsonValueTrait as _;
use std::sync::Arc;
use std::time::Duration;

use crate::root::test_plugins as plugins;

/// The product deployment over the actual native Store with the `auth` section `auth`, built as
/// boot builds it, with no data chain installed yet.
async fn deployment(
    tag: &str,
    auth: impl FnOnce(&std::path::Path) -> serde_json::Value,
) -> busbar_kernel::state::App {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(tag);
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    // 1.6.0 always needs an admin credential, and a `keys` chain mints through it: the operator
    // with its `settings`.
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        crate::root::test_plugins::with_operator(serde_json::json!({
            "providers": {},
            "auth": auth(&directory),
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        })),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let crate::root::min3_boot::fixture::Admitted {
        core: anchor,
        rules,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("actual native Store opens")
        .admit()
        .await;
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
    app
}

/// `app` with the data chain over `names` installed as `App::native_data`, as root installs it
/// (`min3_admin_auth::install`): the candidate's auth set over the app's own Store-backed
/// credential and replay owners. The names here are built-in members: no instance is opened.
pub(super) async fn with_data_chain(
    mut app: busbar_kernel::state::App,
    names: &[&str],
) -> Arc<busbar_kernel::state::App> {
    let core = app
        .governance
        .as_ref()
        .expect("the application Store governs keys")
        .core_store_handle()
        .expect("the governance core store");
    let (_directory, holds, _refresh) = busbar_kernel::directory::KernelDirectory::prepare(
        Arc::clone(&core),
        Arc::new(busbar_kernel::directory::LogEvents),
        Vec::new(),
    )
    .await
    .expect("the directory prepares");
    let owners = crate::root::min3_admin_auth::owners(
        &app,
        &busbar_kernel::config::min3::Min3Config::default(),
        &[],
        Arc::new(busbar_kernel::plugin_records::StoreRecords::new(core)),
    )
    .expect("the Store-backed credential and replay owners");
    let set =
        crate::root::min3_auth::AuthSet::new(Vec::new(), &holds, owners, Duration::from_secs(30))
            .expect("the candidate's auth set");
    let epoch = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    let names: Vec<Box<str>> = names.iter().map(|name| Box::from(*name)).collect();
    app.native_data = Some(Arc::new(
        set.data_chain(epoch, &names)
            .expect("the configured data chain builds"),
    ));
    Arc::new(app)
}

/// The session's admission lease, as the line serve enters one.
pub(super) fn lease() -> busbar_kernel::limits::process_admission::RequestLease {
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
    ProcessAdmission::new(2)
        .try_enter(AdmissionClass::Data)
        .expect("the session's admission lease")
}

async fn admit(
    app: Arc<busbar_kernel::state::App>,
    audience: Option<&str>,
) -> Result<
    (
        busbar_kernel::auth::AuthPrincipal,
        busbar_kernel::governance::PlaneRequestCtx,
    ),
    busbar_kernel::auth::IdentityRefusal,
> {
    tokio::time::timeout(
        Duration::from_secs(10),
        busbar_kernel::auth::admit::admit_session(app, lease(), None, audience.map(str::to_owned)),
    )
    .await
    .expect("the actual session admission completes within ten seconds")
}

#[tokio::test]
async fn an_open_relay_admits_a_session_as_anonymous_under_its_binding() {
    let app = deployment("auth-session-open", |_| {
        serde_json::json!({
            "chain": ["anonymous"],
            "role_bindings": { "anonymous": { "*": { "allowed_pools": ["*"] } } },
        })
    })
    .await;
    let app = with_data_chain(app, &["anonymous"]).await;
    let (principal, gov) = admit(app, Some("urn:aud"))
        .await
        .expect("the open relay admits a session presenting no credential");
    assert_eq!(
        principal.actor_id(),
        "anonymous",
        "the open relay admits the anonymous principal"
    );
    assert!(
        gov.is_governed(),
        "the anonymous principal runs under the key role_bindings.anonymous earns, as on HTTP"
    );
}

#[tokio::test]
async fn an_open_relay_without_an_anonymous_binding_admits_no_session() {
    let app = deployment(
        "auth-session-open-unbound",
        |_| serde_json::json!({ "chain": ["anonymous"] }),
    )
    .await;
    let app = with_data_chain(app, &["anonymous"]).await;
    let refusal = admit(app, Some("urn:aud"))
        .await
        .expect_err("an anonymous principal with no binding earns no key and is not admitted");
    assert_eq!(refusal, busbar_kernel::auth::IdentityRefusal::NoGrant);
}

#[tokio::test]
async fn a_configured_chain_denies_a_session_with_no_credential() {
    let app = deployment("auth-session-keys", |directory| {
        let signing_key = directory.join("signing-key");
        std::fs::write(&signing_key, hex::encode([9u8; 32]))
            .expect("write the actual configured signing key");
        serde_json::json!({ "chain": ["keys"], "signing_key": { "file": signing_key } })
    })
    .await;
    let app = with_data_chain(app, &["keys"]).await;
    let refusal = admit(app, Some("urn:aud"))
        .await
        .expect_err("a configured chain refuses an unauthenticated session");
    assert_eq!(refusal, busbar_kernel::auth::IdentityRefusal::Denied);
}

#[tokio::test]
async fn a_deployment_with_no_data_chain_admits_no_session() {
    let app = deployment("auth-session-unchained", |directory| {
        let signing_key = directory.join("signing-key");
        std::fs::write(&signing_key, hex::encode([9u8; 32]))
            .expect("write the actual configured signing key");
        serde_json::json!({ "chain": ["keys"], "signing_key": { "file": signing_key } })
    })
    .await;
    let refusal = admit(Arc::new(app), None)
        .await
        .expect_err("no data chain: nobody is admitted, never anonymously");
    assert_eq!(refusal, busbar_kernel::auth::IdentityRefusal::Denied);
}

/// The native auth owners a deployment's data chain verifies with, held for as long as its app
/// is used.
pub(super) struct NativeAuth {
    _serving: crate::root::min3_boot::fixture::ServingFixture,
    _auth: crate::root::min3_boot::fixture::auth::AuthFixture,
}

/// `app` with the data chain over `names` installed as `App::native_data`, as root installs it:
/// the `identity-providers` instances `cfg` configures, opened as serving opens them
/// (`ServingFixture::auth`) through `serving`: the one open of the Store `app` holds (a second
/// open of that Store never admits while its writer is live).
/// Each named instance's key set is refreshed first, as core's scheduled refresh does.
#[allow(dead_code)] // TODO(lint-debt): test helper with no remaining caller; delete with its callers.
pub(super) async fn with_native_data(
    app: busbar_kernel::state::App,
    cfg: &busbar_kernel::config::RootCfg,
    serving: crate::root::min3_boot::fixture::ServingFixture,
    names: &[&str],
) -> (Arc<busbar_kernel::state::App>, NativeAuth) {
    with_native_data_warming(app, cfg, serving, names, names).await
}

/// [`with_native_data`], refreshing the key sets of `warm` only: an instance that declares no
/// key-set refresh (the fixture verifier) is in the chain but never warmed.
pub(super) async fn with_native_data_warming(
    app: busbar_kernel::state::App,
    cfg: &busbar_kernel::config::RootCfg,
    serving: crate::root::min3_boot::fixture::ServingFixture,
    names: &[&str],
    warm: &[&str],
) -> (Arc<busbar_kernel::state::App>, NativeAuth) {
    let auth = serving
        .auth(cfg, &app)
        .await
        .expect("every configured identity provider opens as serving opens it");
    auth.warm(warm).await;
    let mut app = app;
    let epoch = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    let names: Vec<Box<str>> = names.iter().map(|name| Box::from(*name)).collect();
    app.native_data = Some(Arc::new(
        auth.set
            .data_chain(epoch, &names)
            .expect("the configured data chain builds"),
    ));
    (
        Arc::new(app),
        NativeAuth {
            _serving: serving,
            _auth: auth,
        },
    )
}

/// `request` with its head charged as the native listener charges it and hands it to a public
/// core route (the token exchange judges that head with the data chain).
pub(super) fn charged(
    mut request: axum::http::Request<axum::body::Body>,
) -> axum::http::Request<axum::body::Body> {
    use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
    let snapshot = ChargedRequestSnapshot::capture_header_map(
        SnapshotInput {
            method: request.method().as_str(),
            path: request.uri().path(),
            query: request.uri().query().unwrap_or(""),
            query_present: request.uri().query().is_some(),
            authority: "",
            headers: request.headers(),
            peer: "",
            tls_peer_cert: &[],
            body: &[],
            now_s: busbar_kernel::store::now(),
        },
        &lease(),
    )
    .expect("the request head is charged");
    request.extensions_mut().insert(snapshot);
    request
}
