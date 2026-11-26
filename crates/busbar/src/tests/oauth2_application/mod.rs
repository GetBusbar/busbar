// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OAuth application assertions compiled by the actual distribution binary.

use busbar_contract::json::JsonValueTrait as _;
use std::collections::HashSet;
use std::sync::Arc;

use busbar_core_oauth2::config::OauthAsCfg;
use busbar_kernel::state::App;

use crate::root::test_plugins as plugins;
use busbar_core_connector::test_support::https::{Client, Response};

mod admin_listener_tests;
mod browser;
mod code_flow_tests;
mod consent_tests;
mod device_tests;
mod fapi2_tests;
mod hosted_login_e2e_tests;
mod hosted_oidc_login_tests;
mod hosted_provider_tests;
mod hosted_routes_tests;
mod mount_tests;
mod registration_tests;

/// The JSON body of `response`, read as a tree (lexemes kept, last duplicate key wins).
async fn read_json(response: Response) -> busbar_contract::json::Value {
    busbar_contract::json::parse_value(&response.bytes().await.expect("the response body reads"))
        .expect("the response body is JSON")
}

fn tls_identity() -> (Arc<rustls::ServerConfig>, &'static str) {
    static IDENTITY: std::sync::LazyLock<(Arc<rustls::ServerConfig>, String)> =
        std::sync::LazyLock::new(|| {
            let cert = busbar_contract::crypto::testing::rcgen::generate_simple_self_signed(vec![
                "127.0.0.1".into(),
            ])
            .expect("the actual OAuth TLS identity");
            let config = busbar_contract::crypto::tls::server_config(|b| {
                b.with_no_client_auth().with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls_pki_types::PrivateKeyDer::Pkcs8(
                        rustls_pki_types::PrivatePkcs8KeyDer::from(
                            cert.signing_key.serialize_der(),
                        ),
                    ),
                )
            })
            .expect("the actual OAuth TLS certificate and key");
            (config, cert.cert.pem())
        });
    (Arc::clone(&IDENTITY.0), &IDENTITY.1)
}

/// A TLS client config trusting the OAuth test CA, built through the crypto facade.
fn client_tls(ca_pem: &str) -> rustls::ClientConfig {
    use rustls::pki_types::{pem::PemObject as _, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots
            .add(cert.expect("the explicit OAuth test CA"))
            .expect("root");
    }
    let config = busbar_contract::crypto::tls::client_config(|b| {
        Ok(b.with_root_certificates(roots).with_no_client_auth())
    })
    .expect("the OAuth TLS client config");
    (*config).clone()
}

/// The OAuth suites' client: `https` with [`client_tls`], `http` in the clear, no redirect followed.
fn client() -> Client {
    Client::new(client_tls(tls_identity().1))
}

async fn serve_tls(listener: tokio::net::TcpListener, router: axum::Router) {
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_identity().0);
    loop {
        let (socket, _) = listener.accept().await.expect("accept OAuth TLS socket");
        let (acceptor, router) = (acceptor.clone(), router.clone());
        tokio::spawn(async move {
            let stream = acceptor
                .accept(socket)
                .await
                .expect("authenticate OAuth TLS");
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    hyper_util::rt::TokioIo::new(stream),
                    hyper_util::service::TowerToHyperService::new(router),
                )
                .await;
        });
    }
}

/// The admin listener, bound BEFORE the deployment is built so `admin_listen` names the socket the
/// operator's browser really reaches: the authorization server publishes its approval pages there.
async fn bind_admin() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the admin listener");
    let at = listener.local_addr().expect("admin address").to_string();
    (listener, at)
}

/// Serve the deployment on two listeners, as the binary does: the data router on `data` (over TLS
/// when `tls`) and the admin router on `admin` (plain HTTP, since no `admin_tls` is configured).
fn serve_split(
    app: Arc<App>,
    data: tokio::net::TcpListener,
    admin: tokio::net::TcpListener,
    tls: bool,
) {
    let (data_router, admin_router, _handle) = busbar_kernel::build_split_routers_with_limits(
        app,
        busbar_kernel_egress::upstream::max_translate_body_bytes(),
        0,
        false,
    );
    tokio::spawn(async move {
        axum::serve(admin, admin_router)
            .await
            .expect("serve the admin listener");
    });
    if tls {
        tokio::spawn(serve_tls(data, data_router));
    } else {
        // The production listener stamps each request with its socket peer, which is what a
        // registration is charged to; a bare `axum::serve` stamps none, so every caller would
        // share the one budget of callers busbar cannot tell apart.
        let data_router = data_router.layer(axum::middleware::from_fn(stamp_peer));
        tokio::spawn(async move {
            axum::serve(
                data,
                data_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .expect("serve the data listener");
        });
    }
}

fn serve_boot_jwks(listener: std::net::TcpListener, app: Arc<App>) {
    let _ = serve_boot_front(listener).set(busbar_kernel::build_router(app));
}

/// The issuer's public origin, over TLS, before its App is published: the deployment that is its
/// own protected resource opens its verifier (which reads the issuer's discovery document and key
/// set at this origin) before the issuer it serves exists. The returned slot takes the router that
/// answers; until then every request is refused 503, and the verifier reads the origin again when
/// it next needs a key.
fn serve_boot_front(listener: std::net::TcpListener) -> Arc<std::sync::OnceLock<axum::Router>> {
    let slot: Arc<std::sync::OnceLock<axum::Router>> = Arc::default();
    let answering = Arc::clone(&slot);
    let router = axum::Router::new().fallback(move |request: axum::extract::Request| {
        let answering = Arc::clone(&answering);
        async move {
            match answering.get() {
                Some(router) => tower::ServiceExt::oneshot(router.clone(), request)
                    .await
                    .unwrap_or_else(|never| match never {}),
                None => axum::response::IntoResponse::into_response(
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                ),
            }
        }
    });
    serve_boot_router(listener, router);
    slot
}

fn serve_boot_router(listener: std::net::TcpListener, router: axum::Router) {
    struct Server {
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.stop.take().expect("one shutdown signal").send(());
            self.thread
                .take()
                .expect("one owned server thread")
                .join()
                .expect("OAuth JWKS server joins");
        }
    }
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the owned OAuth JWKS runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)
                .expect("the actual JWKS listener enters its runtime");
            tokio::select! {
                _ = serve_tls(listener, router) => {},
                _ = stopped => {},
            }
        });
    });
    let server = Server {
        stop: Some(stop),
        thread: Some(thread),
    };

    tokio::spawn(async move {
        let _server = server;
        std::future::pending::<()>().await;
    });
}

/// One MCP `initialize`, the request a protected resource admits a token with.
const RESOURCE_REQUEST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"oauth-flow","version":"1"}}}"#;

/// The operator credential of a [`serve_native_issuer`] deployment: the approval pages are admin
/// pages on the native admin listener, and 1.6 has no open admin posture (D135), so the
/// operator's browser presents it there.
const NATIVE_OPERATOR: &str = "oauth-native-issuer-operator";

/// A deployment serving the authorization server and its protected resource, booted as the binary
/// boots it (`native_admin`, `fapi2_tests::serve`'s production order): the native admin listener
/// judges the operator's approval pages with the configured operator credential
/// ([`NATIVE_OPERATOR`]); the issuer's public origin is served over TLS from the published App,
/// where the resource's verifier discovers it and every OAuth endpoint the test calls answers.
struct NativeIssuer {
    /// `public_url`, over TLS: the issuer's identity and the origin of every OAuth endpoint.
    origin: String,
    /// The admin listener's origin, where the approval pages are published.
    admin: String,
    /// The native data listener, where the protected resource (`/mcp`) admits a token.
    base: String,
    _served: crate::distribution::rig::native_admin::ServedAdmin,
}

/// The `listen` and `admin_listen` loopback addresses, two ports no listener holds now and distinct
/// by construction: both probes are held until both ports are read. Two probes taken one after the
/// other could be handed the same port, since the first is free again once dropped, and the boot
/// then refuses "native listener binds share the same socket address" (loop 41162).
fn loopback_addresses() -> (String, String) {
    let probe = || std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback probe");
    let (first, second) = (probe(), probe());
    let address =
        |p: &std::net::TcpListener| p.local_addr().expect("the probe's address").to_string();
    (address(&first), address(&second))
}

async fn serve_native_issuer(tag: &str, cfg: &OauthAsCfg) -> NativeIssuer {
    use busbar_contract::json::json;
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (store_module, directory, store_settings) = crate::distribution::rig::actual_store(tag);
    crate::dist_root_install::install();
    let verifier = plugins::token_verifier_cdylib_path()
        .expect("build the pinned auth-oidc product cdylib before running OAuth application tests");
    let manifest = plugins::native_manifest("auth", &verifier, plugins::FIXTURE_PUBLISHER);
    let verifier_module = manifest.name.clone();
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(&verifier).expect("the actual auth library reads"),
    );
    std::fs::write(directory.join("auth-product.tar.gz"), archive)
        .expect("stage the actual auth archive");
    let trusted = || plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&trusted());
    let operator_token = directory.join("operator-token");
    std::fs::write(&operator_token, NATIVE_OPERATOR).expect("write the operator input");
    let signing_key = directory.join("signing-key");
    std::fs::write(&signing_key, hex::encode([0x46u8; 32])).expect("write the signing input");

    let front = std::net::TcpListener::bind("127.0.0.1:0").expect("the issuer's TLS front");
    front.set_nonblocking(true).expect("nonblocking TLS front");
    let origin = format!(
        "https://{}",
        front.local_addr().expect("the front's address")
    );
    let (listen, admin_listen) = loopback_addresses();
    let mut document = json!({
        "listen": listen,
        "admin_listen": admin_listen,
        "public_url": origin,
        "issuer": busbar_contract::json::to_value(&cfg.authoring(&busbar_kernel::seal::acquire()))
            .expect("the OAuth config serializes"),
        // The protected resource the issuer issues for: the MCP plane instance at the issuer's
        // origin, its routes bound to it (CC-53), as `fapi2_tests::serve` states it.
        "tools": {
            // An unapproved registration (no tools allowed) at `/servers/*`, where core reads the
            // plane's registrations, so the principal route `/mcp` is mounted.
            "format": 2,
            "servers": {
                "fapi-resource": {
                    "url": origin,
                    "core_upstream": true,
                    "allow_private": true,
                    "pin": { "mechanism": "unpinned" },
                },
            },
            "canonical_uri": origin,
            "routes": {
                "2": { "audience": origin },
                "3": { "audience": origin },
                "4": { "audience": origin },
            },
        },
        "providers": {},
        "store": { "module": store_module, "settings": store_settings },
        "plugins": plugins::config_document(&trusted()),
        "advanced": {},
        "outbound": { "block_private_addresses": false },
        "auth": {
            "chain": ["keys", "oauth-resource"],
            "admin_auth": [operator],
            "signing_key": { "file": signing_key },
            "role_bindings": { "issuer": { "read": { "allowed_tools": ["*"] } }, "oauth-resource": { "read": {} } },
        },
        "identity-providers": {
            "oauth-resource": {
                "module": verifier_module,
                "settings": {
                    "issuer": origin,
                    "audience": origin,
                    "jwks_url": format!("{origin}/jwks"),
                    "ca_cert_pem": tls_identity().1,
                    "role_claim": "scope",
                },
            },
        },
    });
    document["identity-providers"][operator] = json!({
        "module": operator,
        "settings": { "sha256": plugins::operator_sha256_of(&operator_token) },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(document, trusted())
            .at_configured_binds(),
    )
    .await;
    let front = serve_boot_front(front);
    let served = prepared.serve(app).await;
    let _ = front.set(busbar_kernel::build_router(served.current()));
    NativeIssuer {
        origin,
        admin: format!("http://{admin_listen}"),
        base: format!("http://{listen}"),
        _served: served,
    }
}

/// The issuer a test deploys: the deployment's `public_url`, the issuer's only identity, and the
/// `issuer:` settings it serves under.
#[derive(Clone, Copy)]
struct AsDeployment<'a> {
    public_url: &'a str,
    block: &'a OauthAsCfg,
}

/// Build through the shipped root and its normal plugin loader. The required store
async fn application(oauth_as: Option<AsDeployment<'_>>, prior: Option<&App>) -> Arc<App> {
    application_with_resource_auth(oauth_as, prior, false).await
}

async fn application_with_resource_auth(
    oauth_as: Option<AsDeployment<'_>>,
    prior: Option<&App>,
    resource_auth: bool,
) -> Arc<App> {
    build_application(oauth_as, prior, resource_auth, None, None, None).await
}

/// [`application_with_resource_auth`] with `admin_listen` naming an admin listener the test bound
/// first ([`bind_admin`]): the approval pages publish that address, so it must be the real one.
async fn application_with_resource_auth_at(
    oauth_as: Option<AsDeployment<'_>>,
    resource_auth: bool,
    admin_listen: &str,
) -> Arc<App> {
    build_application(
        oauth_as,
        None,
        resource_auth,
        None,
        None,
        Some(admin_listen),
    )
    .await
}

async fn application_with_document(document: serde_json::Value) -> Arc<App> {
    build_application(None, None, false, Some(document), None, None).await
}

async fn application_with_auth_plugin(
    document: serde_json::Value,
    library: &std::path::Path,
) -> Arc<App> {
    build_application(None, None, false, Some(document), Some(library), None).await
}

/// The same build with its refusal returned, for a deployment the product refuses to build.
async fn try_application_with_auth_plugin(
    document: serde_json::Value,
    library: &std::path::Path,
) -> Result<Arc<App>, String> {
    try_build_application(None, None, false, Some(document), Some(library), None).await
}

async fn build_application(
    oauth_as: Option<AsDeployment<'_>>,
    prior: Option<&App>,
    resource_auth: bool,
    document: Option<serde_json::Value>,
    auth_library: Option<&std::path::Path>,
    admin_listen: Option<&str>,
) -> Arc<App> {
    try_build_application(
        oauth_as,
        prior,
        resource_auth,
        document,
        auth_library,
        admin_listen,
    )
    .await
    .expect("the actual product builds the OAuth deployment")
}

/// The product build, its refusal returned: the string `build_app_from_config_with_store` refuses with.
async fn try_build_application(
    oauth_as: Option<AsDeployment<'_>>,
    prior: Option<&App>,
    resource_auth: bool,
    document: Option<serde_json::Value>,
    auth_library: Option<&std::path::Path>,
    admin_listen: Option<&str>,
) -> Result<Arc<App>, String> {
    let hosted_credentials = auth_library.is_some();
    static BUILDING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _building = BUILDING.lock().await;
    // The root's registrations, its issuer of core credentials among them, as main makes them.
    crate::dist_root_install::install();

    let store_library = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&store_library).name;
    let library = std::fs::read(&store_library).expect("the actual store library reads");
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &store_library,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    // The process-wide price authority binds the first Store built, and the protected boot inputs
    // name its directory: every plain build in this process shares that namespace and carries the
    // first application. Hosted-login and resource-auth builds provision their own new namespace.
    let shared = !hosted_credentials && !resource_auth;
    static NAMESPACE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    static FIRST: std::sync::Mutex<Option<Arc<App>>> = std::sync::Mutex::new(None);
    let directory = if shared {
        NAMESPACE
            .get_or_init(|| plugins::scratch("oauth-application-shared"))
            .clone()
    } else {
        let instance = busbar_kernel::door::op_id().counter();
        plugins::scratch(&format!("oauth-application-{instance}"))
    };
    let first = if shared && prior.is_none() {
        FIRST.lock().unwrap_or_else(|p| p.into_inner()).clone()
    } else {
        None
    };
    let prior = prior.or(first.as_deref());
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");

    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let mut document = document.unwrap_or_else(|| {
        serde_json::json!({
            "providers": {},
            "auth": { "chain": [] },
            "advanced": {  },
        })
    });
    document["store"] = serde_json::json!({"module":module,"settings":settings});
    if let Some(at) = admin_listen {
        document["admin_listen"] = serde_json::json!(at);
    }
    if let Some(deployment) = oauth_as {
        document["public_url"] = serde_json::json!(deployment.public_url);
        // The protected resource the issuer issues for (its audience): the MCP plane instance
        // (its section is `tools:`) with its route bound to the issuer's origin. Core reads only
        // the settled `routes.<id>.audience` (a plane's `canonical_uri` lands there for the NEXT
        // boot), so the route states it. With no protected resource the issuer issues nothing and
        // serves nothing.
        if document.get("tools").is_none() {
            document["tools"] = serde_json::json!({
                "format": 2,
                "canonical_uri": deployment.public_url,
                "routes": { "2": { "audience": deployment.public_url } },
            });
        }
        // The deployment's signing input: core's at-rest key derives from it, and the issuer seals
        // the signing key it generates under that key (it never keeps a private key in the clear).
        if document["auth"]["signing_key"].is_null() {
            let signing_key = directory.join("signing-key");
            std::fs::write(&signing_key, hex::encode([0x46u8; 32]))
                .expect("write the signing input");
            document["auth"]["signing_key"] = serde_json::json!({ "file": signing_key });
        }
        // The issuer seals a generated signing key under core's at-rest key, derived from
        // `auth.signing_key`: a deployment that names none supplies that root.
        if document["auth"].get("signing_key").is_none() {
            let root = directory.join("signing-key");
            std::fs::write(&root, hex::encode([0x4f_u8; 32]))
                .expect("write the test signing input");
            document["auth"]["signing_key"] = serde_json::json!({ "file": root });
        }
        document["issuer"] =
            serde_json::to_value(deployment.block.authoring(&busbar_kernel::seal::acquire()))
                .expect("the OAuth config serializes");
    }
    let auth_library = auth_library.map(std::path::Path::to_owned).or_else(|| {
        resource_auth.then(|| {
            plugins::token_verifier_cdylib_path().expect(
                "build the pinned auth-oidc product cdylib before running OAuth application tests",
            )
        })
    });
    let auth_name = auth_library.map(|path| {
        let manifest = crate::root::test_plugins::native_manifest(
            "auth",
            &path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let name = manifest.name.clone();
        let library = std::fs::read(&path).expect("the actual auth library reads");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("auth-product.tar.gz"), archive)
            .expect("stage the actual auth archive");
        name
    });
    // The issuer of core credentials serves only what a plane instance that serves HTTP routes
    // names as its route audience (`<term>.routes.<id>.audience`): a resource-auth deployment
    // stages the SDK test kit's recording plane image (`busbar-ci-checks test-libs`, the
    // `test_recording_plane` row) as any dropped-in plane arrives, and binds its route to this
    // deployment's public URL below.
    let recording = resource_auth.then(|| {
        crate::root::exit::needs_dropped_in_plugins("BUSBAR_TEST_PLANE_RECORDING_CDYLIB");
        let image = std::path::PathBuf::from(
            std::env::var_os("BUSBAR_TEST_PLANE_RECORDING_CDYLIB")
                .expect("BUSBAR_TEST_PLANE_RECORDING_CDYLIB names the recording plane image"),
        );
        let manifest = crate::root::test_plugins::native_manifest(
            "plane",
            &image,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let alias = manifest.alias.clone();
        let name = manifest.name.clone();
        let bytes = std::fs::read(&image).expect("the recording plane image reads");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &bytes);
        std::fs::write(directory.join(format!("{name}.tar.gz")), archive)
            .expect("stage the recording plane archive");
        alias
    });
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    // 1.6.0 always needs an admin credential: the start stage runs over the staged images (so the
    // dropped-in auth image answers its module word), the operator binds, and it is stated.
    let mut document = crate::root::test_plugins::with_operator_of(document, &plugins);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;

    let mut fresh_store = None;
    let authorization_server = if resource_auth {
        let deploy = busbar_kernel::config::deploy_from_deserializer(
            document.clone(),
            &crate::root::boot::axis_test_grammar(),
        )
        .expect("the authorization-server bootstrap deployment parses");
        let config = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the authorization-server bootstrap deployment resolves");
        // Retain the exclusive creation provenance across construction stages. A prior
        // App never acquires a fresh receipt merely because this helper rebuilds it.
        fresh_store = if prior.is_none() {
            Some(
                plugins::provision_fresh_application_store(&config, &plugins, &directory)
                    .await
                    .expect(
                        "the fixture exclusively provisions its new authorization-server Store",
                    ),
            )
        } else {
            None
        };
        let rules = crate::root::min3_boot::fixture::carry(
            match &fresh_store {
                Some(fresh) => fresh.rules(),
                None => prior
                    .expect("retained authorization-server app")
                    .root_rules
                    .clone(),
            },
            rules.clone(),
        );
        let opened_store = match &fresh_store {
            Some(fresh) => fresh.opened(),
            None => prior
                .expect("retained authorization-server app")
                .governance
                .as_ref()
                .expect("retained governance")
                .core_store_handle()
                .unwrap(),
        };
        let (app, _rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
            crate::root::test_plugins::plaintext_listeners(config),
            plugins.clone(),
            None,
            HashSet::new(),
            HashSet::new(),
            (None, None),
            prior,
            &rules,
            Some(opened_store),
            false,
        )
        .await
        .expect("the actual authorization server builds before resource-auth READY");
        if let Some(fresh) = &fresh_store {
            assert!(
                Arc::ptr_eq(
                    &fresh.opened(),
                    &app.governance
                        .as_ref()
                        .expect("the AS owns governance")
                        .core_store_handle()
                        .unwrap(),
                ),
                "the AS construction must retain the provisioner's actual Store"
            );
        }
        drop(limits);
        Some(Arc::new(app))
    } else {
        None
    };
    let jwks_tls = authorization_server.as_ref().map(|_| {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("the OAuth JWKS TLS listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking JWKS listener");
        let url = format!("https://{}/jwks", listener.local_addr().unwrap());
        (tls_identity().1, url, listener)
    });
    if resource_auth {
        let deployment =
            oauth_as.expect("resource auth verifies this configured authorization server");
        let name = auth_name.expect("the actual resource verifier was staged");
        // Beside the operator credential's entry ([`crate::root::test_plugins::with_operator`]).
        document["identity-providers"]["oauth-resource"] = serde_json::json!({
            "module": name,
            "settings": {
                "issuer": deployment.public_url,
                "audience": deployment.public_url,
                "jwks_url": jwks_tls.as_ref().expect("the JWKS TLS listener").1,
                "ca_cert_pem": jwks_tls.as_ref().expect("the JWKS TLS certificate").0,
                "role_claim": "scope",
            },
        });
        document["auth"]["chain"] = serde_json::json!(["oauth-resource"]);
        document["auth"]["role_bindings"] = serde_json::json!({
            "oauth-resource": { "read": {} },
        });
    }
    // The recording plane's section: its own settings (where it records and under which phase) and
    // the route audience core reads, this deployment's public URL.
    let grammar = match &recording {
        Some(alias) => {
            let public_url = document["public_url"].clone();
            document[alias.as_str()] = serde_json::json!({
                "capture_to": directory.to_string_lossy(),
                "phase": "boot",
                "routes": { "1": { "audience": public_url } },
            });
            crate::root::min3_boot::fixture::grammar(&plugins)
                .expect("the staged images describe the product grammar")
        }
        None => crate::root::boot::axis_test_grammar(),
    };
    let deploy = busbar_kernel::config::deploy_from_deserializer(document, &grammar)
        .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    // Only construction has occurred: no JWKS or application listener serves yet.
    // Finalize the originally created namespace against its eventual marked domain.
    let initialized_store = if let Some(fresh) = fresh_store {
        Some(
            fresh
                .initialize_principal_format(&config, &plugins)
                .await
                .expect("the new Store receives its baseline before serving"),
        )
    } else {
        None
    };
    if let Some((_, _, listener)) = jwks_tls {
        serve_boot_jwks(
            listener,
            Arc::clone(
                authorization_server
                    .as_ref()
                    .expect("the actual AS is ready"),
            ),
        );
    }
    let opened_store = initialized_store.or_else(|| {
        authorization_server.as_ref().map(|app| {
            let gov = app
                .governance
                .as_ref()
                .expect("the actual AS owns governance");
            crate::root::min3_boot::fixture::Admitted {
                core: gov
                    .core_store_handle()
                    .expect("the actual AS owns native persistence"),
                rules: app.root_rules.clone(),
            }
        })
    });

    let (opened_store, overlay) = if hosted_credentials {
        assert!(
            prior.is_none(),
            "hosted fixture provisioning requires a new namespace"
        );
        let registry = busbar_kernel::plugins_preflight(
            config.store.as_ref(),
            config.auth.as_ref(),
            &config.identity_providers,
            &config.hooks,
            &plugins,
            &config.export,
        )
        .expect("the actual hosted-login plugins are admitted");
        let requirements = busbar_kernel::governance::principal_transition::requirements(
            &config,
            registry.as_ref(),
        )
        .expect("the admitted hosted-login principal requirements resolve");
        let opened = if requirements
            .iter()
            .any(|requirement| !requirement.format.is_empty())
        {
            // A marked auth image: the new namespace takes its continuity receipt.
            match plugins::provision_fresh_application_store(&config, &plugins, &directory).await {
                Ok(fresh) => fresh.initialize_principal_format(&config, &plugins).await,
                Err(error) => Err(error),
            }
        } else {
            match crate::root::min3_boot::fixture::open(&config, &plugins, rules.clone()).await {
                Ok(opened) => Ok(opened.admit().await),
                Err(error) => Err(error),
            }
        }
        .expect("the actual hosted-login Store anchors its config authority");
        let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(opened.core.clone())
            .expect("the actual hosted-login Store supports a writable config overlay");
        (Some(opened), Some(overlay))
    } else {
        (opened_store, None)
    };
    let carried = authorization_server.as_deref().or(prior);
    // A plain build over the shared namespace carries the first application's Store and rules
    // only: the planes a deployment mounts are fixed at its boot, so each configuration is a
    // fresh boot over that one Store, never a reload that holds the new plane for restart.
    let build_prior = if shared { None } else { carried };
    let opened_store = match opened_store {
        Some(opened) => opened,
        None => {
            if let Some(app) = carried {
                crate::root::min3_boot::fixture::Admitted {
                    core: app
                        .governance
                        .as_ref()
                        .expect("retained governance")
                        .core_store_handle()
                        .unwrap(),
                    rules: app.root_rules.clone(),
                }
            } else {
                crate::root::min3_boot::fixture::open(&config, &plugins, rules.clone())
                    .await
                    .expect("the actual backend opens")
                    .admit()
                    .await
            }
        }
    };
    let rules = crate::root::min3_boot::fixture::carry(opened_store.rules, rules);
    let opened_store = opened_store.core;
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugins,
        overlay,
        HashSet::new(),
        HashSet::new(),
        (None, None),
        build_prior,
        &rules,
        Some(opened_store),
        false,
    )
    .await?;
    limits.stage_boot();
    let price_store = app
        .governance
        .as_ref()
        .expect("the OAuth deployment owns governance")
        .core_store_handle()
        .expect("the OAuth deployment retains its admitted Store");
    if let Some(bound) = crate::root::kernel::ROOT_RATE_CARD.rate_card_store() {
        assert!(
            bound.is_bound_to(&price_store),
            "OAuth reloads must retain the price authority's exact CoreStore"
        );
    } else {
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(price_store, busbar_kernel::door::op_id().counter())
            .expect("the first OAuth deployment binds its native price Store");
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the first OAuth deployment boots its native price history");
    }
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    // The boot settles the issuer once the planes have settled their audiences
    // (`root::min3_boot`); this fixture stops at the application build, so it settles with the
    // one protected resource it wrote. Until then only the metadata and JWKS paths answer.
    if let Some(deployment) = oauth_as {
        busbar_kernel::issuer::seam::settle(app.issuer(), vec![deployment.public_url.to_owned()])
            .await?;
    }
    let app = Arc::new(app);
    if shared {
        FIRST
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_or_insert_with(|| Arc::clone(&app));
    }
    Ok(app)
}

async fn stamp_peer(
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    request
        .extensions_mut()
        .insert(busbar_kernel::auth::login_limits::ClientAddr(peer));
    next.run(request).await
}
