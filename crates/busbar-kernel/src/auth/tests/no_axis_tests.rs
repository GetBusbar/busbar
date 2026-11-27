// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE AUTH ROLES WITH NO PLUGIN AUTH AXIS: a module that is neither `keys`, an unset operator row
//! nor one a native auth image answers is refused, after its settings resolve (a settings refusal
//! wins); the operator carries nothing; the chain's default inbound style and issued credential are
//! empty. These pin the behaviour the build has when no `kind: auth` plugin axis exists.

use std::sync::Arc;

use busbar_contract::auth::LoginKind;
use busbar_plugin_abi::auth::{FB_LOGIN_CREDENTIAL, FB_LOGIN_REDIRECT, M_LOGIN, M_VERIFY};
use busbar_plugin_abi::host_side::caller::BoxFut;
use busbar_ports::auth::{
    AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut, UpstreamIn, Verify,
    VerifyAnswer,
};
use busbar_ports::{CallCx, PortError};

use crate::auth::login::{
    begin_redirect_judged, bind_native_logins, complete_redirect, login_method, login_methods,
    BoundLogins, LoginJudged, LoginMethods,
};
use crate::auth::native_chain::OpenedAuth;
use crate::auth::{AdminAuthChain, AuthMiddleware};
use crate::config::{AuthCfg, AuthChainEntry, AuthMethodCfg};

const MODULE: &str = "idp-plugin";

#[derive(Debug, Default)]
struct Rows;

impl busbar_contract::plugin_rows::PluginRows for Rows {
    fn resolve(&self, name: &str) -> Option<busbar_contract::plugin_rows::Row> {
        (name == MODULE).then(|| crate::tests::dropped(MODULE, MODULE, "auth"))
    }
    fn archive_sha256(&self, _: &str) -> Option<String> {
        None
    }
    fn unresolved_reason(&self, _: &str) -> Option<busbar_contract::plugin_rows::Skipped> {
        None
    }
    fn loadable(&self) -> Vec<busbar_contract::plugin_rows::Row> {
        Vec::new()
    }
    fn linked(&self) -> Vec<busbar_contract::plugin_rows::Row> {
        Vec::new()
    }
    fn skipped(&self) -> Vec<busbar_contract::plugin_rows::Skipped> {
        Vec::new()
    }
    fn secret_refusal(&self, name: &str) -> String {
        format!("no secret '{name}'")
    }
    fn kind_refusal(&self, kind: &str, _: &str, name: &str) -> String {
        format!("no {kind} '{name}'")
    }
    fn secret_slots(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn into_any(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }
}

fn registry() -> Arc<dyn busbar_contract::plugin_rows::PluginRows> {
    Arc::new(Rows)
}

/// Settings holding a secret reference at a path the plugin does not declare: resolution refuses.
fn refused_settings() -> busbar_contract::plugin_settings::Settings {
    busbar_contract::json::parse_str(
        r#"{"token": {"$secret": {"module": "env", "settings": {"name": "IDP_TOKEN"}}}}"#,
    )
    .expect("settings holding an undeclared secret reference")
}

fn entry(settings: Option<busbar_contract::plugin_settings::Settings>) -> AuthChainEntry {
    let mut entry = AuthChainEntry::bare(MODULE);
    entry.name = "idp".into();
    if let Some(settings) = settings {
        entry.settings = settings;
    }
    entry
}

fn chain_of(entries: Vec<AuthChainEntry>) -> AuthCfg {
    let mut cfg = AuthCfg::default_none();
    cfg.chain = entries;
    cfg
}

fn admin_of(entry: AuthChainEntry) -> AuthCfg {
    let mut cfg = AuthCfg::default_none();
    cfg.admin_auth = vec![entry];
    cfg
}

fn method_of(settings: Option<busbar_contract::plugin_settings::Settings>) -> AuthCfg {
    let mut cfg = AuthCfg::default_none();
    cfg.methods.insert(
        "idp".into(),
        AuthMethodCfg {
            module: MODULE.into(),
            browser_login: None,
            settings: settings.unwrap_or_default(),
        },
    );
    cfg
}

fn secrets() -> crate::config::secret::SecretResolver {
    crate::config::secret::SecretResolver::builtins_only()
}

fn login(cfg: &AuthCfg) -> Result<LoginMethods, String> {
    LoginMethods::build_on(cfg, registry().as_ref(), &secrets())
}

#[test]
fn a_chain_module_no_axis_answers_is_refused() {
    let Err(refusal) = AuthMiddleware::new(&chain_of(vec![entry(None)]), &registry(), &secrets())
    else {
        panic!("a chain module no auth axis answers built");
    };
    assert_eq!(
        refusal,
        "auth.chain module 'idp-plugin' could not be loaded as a `kind: auth` plugin: no `kind: \
         auth` plugin answers to 'idp-plugin'"
    );
}

#[test]
fn a_chain_module_settings_refusal_wins_over_the_missing_axis() {
    let cfg = chain_of(vec![entry(Some(refused_settings()))]);
    let Err(refusal) = AuthMiddleware::new(&cfg, &registry(), &secrets()) else {
        panic!("a chain module whose settings refuse built");
    };
    assert!(
        refusal.starts_with("auth.chain module 'idp-plugin' settings: ")
            && !refusal.contains("no `kind: auth` plugin answers"),
        "{refusal}"
    );
}

#[test]
fn a_keys_chain_has_no_readers_carriers_or_issued_credential() {
    let mw = AuthMiddleware::new(
        &chain_of(vec![AuthChainEntry::bare(crate::config::KEYS_MODULE)]),
        &registry(),
        &secrets(),
    )
    .expect("a keys-only chain builds");
    assert!(mw.keys_in_chain);
    assert!(mw.chain.is_empty());
    assert!(mw.carriers.is_empty());
    assert!(mw.issued.kinds().next().is_none());
}

/// INB-009: `anonymous` is the chain's built-in member; it opens no plugin, reads no credential and
/// is not `keys` (the native chain admits it: `NativeChain::data_with`).
#[test]
fn an_anonymous_chain_builds_with_no_reader_and_no_keys() {
    let mw = AuthMiddleware::new(
        &chain_of(vec![AuthChainEntry::bare(
            crate::auth::native_chain::ANONYMOUS,
        )]),
        &registry(),
        &secrets(),
    )
    .expect("a chain naming the built-in member anonymous builds");
    assert!(!mw.keys_in_chain);
    assert!(mw.chain.is_empty());
    assert!(mw.carriers.is_empty());
    assert!(mw.issued.kinds().next().is_none());
}

/// INB-009: the admin API never admits a caller that presents no credential: `anonymous` is no
/// admin chain member, so an admin chain naming it does not build.
#[test]
fn an_admin_chain_naming_anonymous_is_refused() {
    let admin = admin_of(AuthChainEntry::bare(crate::auth::native_chain::ANONYMOUS));
    assert!(
        AdminAuthChain::build(&admin, &registry(), &secrets()).is_err(),
        "an admin chain naming anonymous built"
    );
}

#[test]
fn an_empty_chain_has_no_carriers_or_issued_credential() {
    let mw = AuthMiddleware::new(&chain_of(Vec::new()), &registry(), &secrets())
        .expect("an empty chain builds");
    assert!(!mw.keys_in_chain);
    assert!(mw.carriers.is_empty());
    assert!(mw.issued.kinds().next().is_none());
}

#[test]
fn an_admin_module_no_axis_answers_is_refused() {
    let Err(refusal) = AdminAuthChain::build(&admin_of(entry(None)), &registry(), &secrets())
    else {
        panic!("an admin module no auth axis answers built");
    };
    assert_eq!(
        refusal,
        "auth.admin_auth provider 'idp' (module 'idp-plugin') could not be loaded as a `kind: \
         auth` plugin: no `kind: auth` plugin answers to 'idp-plugin'"
    );
}

#[test]
fn an_admin_module_settings_refusal_wins_over_the_missing_axis() {
    let cfg = admin_of(entry(Some(refused_settings())));
    let Err(refusal) = AdminAuthChain::build(&cfg, &registry(), &secrets()) else {
        panic!("an admin module whose settings refuse built");
    };
    assert!(
        refusal.starts_with("identity-providers.idp settings: ")
            && !refusal.contains("no `kind: auth` plugin answers"),
        "{refusal}"
    );
}

#[test]
fn a_keys_admin_chain_opens_nothing_and_the_operator_carries_nothing() {
    let cfg = admin_of(AuthChainEntry::bare(crate::config::KEYS_MODULE));
    let admin = AdminAuthChain::build(&cfg, &registry(), &secrets()).expect("keys admin builds");
    assert!(admin.modules.is_empty());
    assert!(admin.operator.carriers().is_empty());
}

/// D-OPERATOR (E6's finding (a)): an `admin_auth` module a native (MIN-3) auth image answers opens nothing here: the root
/// builds that admin chain natively over the image's opened instance (`root::min3_admin_auth`).
#[test]
fn an_admin_module_a_native_image_answers_opens_no_door_instance() {
    crate::preflight::publish_root_rows(crate::preflight::RootInstall {
        native_auth: Some(|module| module == "native-op"),
        ..Default::default()
    });
    let mut entry = AuthChainEntry::bare("native-op");
    entry.name = "native-op".into();
    if let Err(refusal) = AdminAuthChain::build(&admin_of(entry), &registry(), &secrets()) {
        panic!(
            "a natively answered admin module opens no door instance, yet the build refused: {refusal}"
        );
    }
}

/// NATIVE-AUTH-BOOT: an `auth.chain` module a native (MIN-3) auth image answers (a signature verifier,
/// say) opens nothing in the door chain: the root builds the native data chain over the image's
/// opened instance (`root::min3_auth`), so the kernel's build does not refuse it.
#[test]
fn a_chain_module_a_native_image_answers_opens_no_door_instance() {
    crate::preflight::publish_root_rows(crate::preflight::RootInstall {
        native_auth: Some(|module| module == "native-op"),
        ..Default::default()
    });
    let mut entry = AuthChainEntry::bare("native-op");
    entry.name = "aws".into();
    let chain = match AuthMiddleware::new(&chain_of(vec![entry]), &registry(), &secrets()) {
        Ok(chain) => chain,
        Err(refusal) => panic!(
            "a natively answered chain module opens no door instance, yet the build refused: \
             {refusal}"
        ),
    };
    assert!(chain.chain.is_empty());
}

/// A data chain that names only a native auth image's position holds no verifier of its own, so
/// it is never an open relay: only the native data chain admits a credential for that position
/// (BA-F-9: one walk; a request with no native admission is refused, `one_authn_tests.rs`).
#[test]
fn a_chain_naming_only_a_native_image_is_never_open() {
    crate::preflight::publish_root_rows(crate::preflight::RootInstall {
        native_auth: Some(|module| module == "native-op"),
        ..Default::default()
    });
    let mut entry = AuthChainEntry::bare("native-op");
    entry.name = "aws".into();
    let chain = AuthMiddleware::new(&chain_of(vec![entry]), &registry(), &secrets())
        .expect("a natively answered chain module builds");
    assert!(
        !chain.is_open(),
        "a chain naming a native verifier is not an open relay"
    );
}

/// ISSUED-SHAPES: the data chain carries the issued shapes the admitted auth images declare
/// (the root's `native_issued`), whatever the chain names: a mint naming the kind mints with the
/// declared shape, and a kind no image declares stays unissued.
#[test]
fn the_chain_carries_the_issued_shapes_the_admitted_images_declare() {
    fn declared() -> crate::issued::IssuedShapes {
        crate::issued::IssuedShapes::new(vec![(
            "alpha",
            crate::issued::IssuedShape {
                id_prefix: "EXMA".into(),
                id_len: 20,
                id_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".into(),
                secret_len: 40,
                secret_alphabet: "abc+/".into(),
            },
        )])
    }
    crate::preflight::publish_root_rows(crate::preflight::RootInstall {
        native_issued: Some(declared),
        ..Default::default()
    });
    let mw = AuthMiddleware::new(
        &chain_of(vec![AuthChainEntry::bare(
            crate::auth::native_chain::ANONYMOUS,
        )]),
        &registry(),
        &secrets(),
    )
    .expect("an anonymous chain builds");
    assert_eq!(mw.issued_shapes(), &declared());
    assert_eq!(
        mw.issued_shapes()
            .for_issuing("alpha")
            .map(|shape| shape.id_len),
        Ok(20)
    );
    assert!(mw.issued_shapes().for_issuing("other").is_err());
}

#[test]
fn a_login_method_no_axis_answers_is_refused() {
    let Err(refusal) = login(&method_of(None)) else {
        panic!("a login method no auth axis answers built");
    };
    assert_eq!(
        refusal,
        "identity-providers.idp (module 'idp-plugin') could not be loaded as a `kind: auth` login \
         plugin: no `kind: auth` plugin answers to 'idp-plugin'"
    );
}

#[test]
fn a_login_method_settings_refusal_wins_over_the_missing_axis() {
    let Err(refusal) = login(&method_of(Some(refused_settings()))) else {
        panic!("a login method whose settings refuse built");
    };
    assert!(
        refusal.starts_with("identity-providers.idp settings: ")
            && !refusal.contains("no `kind: auth` plugin answers"),
        "{refusal}"
    );
}

#[test]
fn no_login_methods_build_empty() {
    let methods = login(&AuthCfg::default_none()).expect("no methods build");
    assert!(methods.methods.is_empty());
}

/// NATIVE-AUTH-BOOT: a provider whose module a native (MIN-3) auth image answers, with no
/// `browser_login` block (a route verifier such as a webhook signer bound by
/// `<plane>.routes.<r>.auth_instances`), asks for no hosted login: it is no login method, so the
/// build does not refuse it; its instance is the root's native chain's.
#[test]
fn a_native_provider_without_browser_login_is_no_login_method() {
    crate::preflight::publish_root_rows(crate::preflight::RootInstall {
        native_auth: Some(|module| module == "native-op"),
        ..Default::default()
    });
    let mut cfg = AuthCfg::default_none();
    cfg.methods.insert(
        "signer".into(),
        AuthMethodCfg {
            module: "native-op".into(),
            browser_login: None,
            settings: Default::default(),
        },
    );
    let methods = match login(&cfg) {
        Ok(methods) => methods,
        Err(refusal) => panic!("a native verifier-only provider refused boot: {refusal}"),
    };
    assert!(methods.methods.is_empty());
}

/// The config of one provider `corp-sso` whose module the native image `native-op` answers, asking
/// for hosted login; its settings name its identity provider at `https://idp.example`.
fn native_hosted_login() -> AuthCfg {
    native_hosted_login_with(
        busbar_contract::json::json!({ "authorize_base": "https://idp.example" }),
    )
}

/// [`native_hosted_login`] with the provider settings `settings`.
fn native_hosted_login_with(settings: busbar_contract::json::Value) -> AuthCfg {
    crate::preflight::publish_root_rows(crate::preflight::RootInstall {
        native_auth: Some(|module| module == "native-op"),
        ..Default::default()
    });
    let mut cfg = AuthCfg::default_none();
    // Hosted login keys its cookie, sealed STATE and limiter from the signing key.
    cfg.signing_key = Some(crate::config::secret::descriptor_reference(
        "BUSBAR_T_LOGIN_SIGNING_KEY",
    ));
    cfg.methods.insert(
        "corp-sso".into(),
        AuthMethodCfg {
            module: "native-op".into(),
            browser_login: Some(crate::config::BrowserLoginCfg {
                max_failures: None,
                failure_window: None,
            }),
            settings: settings_of(settings),
        },
    );
    cfg
}

/// A provider settings bag holding `settings` (an object).
fn settings_of(
    settings: busbar_contract::json::Value,
) -> busbar_contract::plugin_settings::Settings {
    busbar_contract::json::from_value(&settings)
        .unwrap_or_else(|refusal| panic!("provider settings are an object: {settings}: {refusal}"))
}

/// A test app serving `methods` under `public_url`.
fn app_with(methods: LoginMethods, public_url: Option<&str>) -> crate::state::App {
    let mut app = (*crate::inbound::native::tests::app()).clone();
    app.login_methods = Arc::new(methods);
    app.public_url = public_url.map(String::from);
    app
}

/// A native auth image's port that states `facts` and answers no step (a bind never calls it).
struct FactsOnly(u64);

fn not_declared<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
    Box::pin(async {
        Err(PortError::Call(
            busbar_plugin_abi::fail::CallError::NotDeclared,
        ))
    })
}

impl AuthPort for FactsOnly {
    fn facts(&self) -> u64 {
        self.0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        Verify::Done(Ok(VerifyAnswer::NotMine))
    }
    fn login<'a>(
        &'a self,
        _: CallCx,
        _: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
        panic!("a bind never calls the plugin")
    }
    fn outbound<'a>(
        &'a self,
        _: CallCx,
        _: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
        not_declared()
    }
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
        Box::pin(async { Ok(None) })
    }
    fn serve<'a>(
        &'a self,
        _: CallCx,
        _: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>> {
        not_declared()
    }
}

/// The opened instance of `corp-sso`: describe facts `facts`, D_METHODS `methods`.
fn opened(facts: u64, methods: u64) -> OpenedAuth {
    OpenedAuth {
        who: crate::plane_driver::port_intents::Namespace {
            plugin: "native-op".into(),
            name: "corp-sso".into(),
            instance: 7,
            slot: 1,
        },
        port: Arc::new(FactsOnly(facts)),
        methods,
        out_of_process: false,
        limits: Default::default(),
    }
}

fn bind(app: &crate::state::App, opened: &OpenedAuth) -> Result<BoundLogins, String> {
    bind_native_logins(app, std::iter::once(("corp-sso", opened)))
}

/// [`bind`] with hosted credential sign-in offered explicitly.
fn bind_offering_credential(
    app: &crate::state::App,
    opened: &OpenedAuth,
) -> Result<BoundLogins, String> {
    crate::auth::login::bind_native_logins_offering_credential(
        app,
        std::iter::once(("corp-sso", opened)),
    )
}

/// FINISH-g4-plugin-login (A): a native image's provider that asks for hosted login
/// (`browser_login`) builds a button whose door is EMPTY until the root binds the generation's
/// opened instance to it. Unbound, it is hidden from the chooser and every step answers NotRun
/// (fail closed: the plugin is never entered).
#[tokio::test]
async fn a_native_provider_asking_for_hosted_login_builds_an_unbound_button() {
    let methods = match login(&native_hosted_login()) {
        Ok(methods) => methods,
        Err(refusal) => panic!("a native provider's hosted-login ask refused the build: {refusal}"),
    };
    let method = methods
        .methods
        .get("corp-sso")
        .expect("the hosted-login ask is a login method");
    assert!(method.has_button, "a browser_login block renders a button");
    assert!(method.door.get().is_none(), "the build binds no instance");
    let app = app_with(methods, Some("https://busbar.example"));
    assert_eq!(
        login_methods(&app).count(),
        0,
        "an unbound method is hidden"
    );
    assert!(login_method(&app, "corp-sso").is_none());
    assert_eq!(
        begin_redirect_judged(
            &app,
            "corp-sso",
            "https://busbar.example/auth/token",
            "state-key",
            "nonce",
        )
        .await
        .err(),
        Some(LoginJudged::NotRun),
        "an unbound begin never enters a plugin"
    );
    assert_eq!(
        complete_redirect(
            &app,
            "corp-sso",
            "code=c&state=state-key",
            "sealed",
            "state-key",
            "nonce",
            "https://busbar.example/auth/token",
        )
        .await,
        (LoginJudged::NotRun, None),
        "an unbound callback never enters a plugin"
    );
}

/// (B): a port that declares M_LOGIN with FB_LOGIN_REDIRECT binds as a redirect method, and the
/// chooser then shows it.
#[test]
fn a_redirect_login_image_binds_as_redirect() {
    let methods = login(&native_hosted_login()).expect("builds");
    let app = app_with(methods, Some("https://busbar.example"));
    bind(&app, &opened(FB_LOGIN_REDIRECT, M_VERIFY | M_LOGIN)).expect("a redirect image binds");
    let view = login_method(&app, "corp-sso").expect("bound and shown");
    assert!(view.has_button);
    assert_eq!(view.login_kind, LoginKind::Redirect);
    assert_eq!(login_methods(&app).count(), 1);
}

/// (B): a credential image binds as a credential method where hosted credential sign-in is offered
/// (the held LDAP pin bump; refused on this branch, see the round 4 (8) test below).
#[test]
fn a_credential_login_image_binds_as_credential() {
    let methods = login(&native_hosted_login()).expect("builds");
    let app = app_with(methods, Some("https://busbar.example"));
    bind_offering_credential(&app, &opened(FB_LOGIN_CREDENTIAL, M_LOGIN))
        .expect("a credential image binds");
    let view = login_method(&app, "corp-sso").expect("bound and shown");
    assert_eq!(view.login_kind, LoginKind::Credential);
}

/// (B) P1: an image that declares no login, whose login facts are invalid, or that was not opened
/// refuses the generation, and the refusal names the operator's key.
#[test]
fn an_image_that_cannot_serve_the_login_refuses_the_bind() {
    for (facts, methods, why) in [
        (FB_LOGIN_REDIRECT, M_VERIFY, "a login bit without M_LOGIN"),
        (0, M_VERIFY, "no login at all"),
        (
            FB_LOGIN_REDIRECT | FB_LOGIN_CREDENTIAL,
            M_LOGIN,
            "both login kinds",
        ),
        (0, M_LOGIN, "M_LOGIN with no kind"),
    ] {
        let built = login(&native_hosted_login()).expect("builds");
        let app = app_with(built, Some("https://busbar.example"));
        let Err(refusal) = bind(&app, &opened(facts, methods)) else {
            panic!("{why}: bound");
        };
        assert!(
            refusal.contains(": identity-providers.corp-sso.browser_login: "),
            "{why}: {refusal}"
        );
        assert!(
            login_method(&app, "corp-sso").is_none(),
            "{why}: a refused bind leaves the method unbound"
        );
    }
    let built = login(&native_hosted_login()).expect("builds");
    let app = app_with(built, Some("https://busbar.example"));
    let Err(refusal) = bind_native_logins(&app, std::iter::empty()) else {
        panic!("a method with no opened instance bound");
    };
    assert!(
        refusal.contains(": identity-providers.corp-sso.browser_login: "),
        "{refusal}"
    );
}

/// (A) P2: hosted login needs an absolute https `public_url` (http only for a loopback host) with
/// no user info; the refusal names the operator's key and never echoes the URL.
#[test]
fn hosted_login_refuses_a_public_url_it_cannot_redirect_to() {
    for bad in [
        None,
        Some("/x"),
        Some("http://example.com"),
        Some("https://u:p@h"),
    ] {
        let built = login(&native_hosted_login()).expect("builds");
        let app = app_with(built, bad);
        let Err(refusal) = bind(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN)) else {
            panic!("public_url {bad:?} bound a hosted login");
        };
        assert!(
            refusal.contains(": identity-providers.corp-sso.browser_login: "),
            "{bad:?}: {refusal}"
        );
        assert!(
            refusal.contains("public_url"),
            "{bad:?}: the refusal says what to fix: {refusal}"
        );
        assert!(
            !refusal.contains("u:p"),
            "the refusal never echoes user info: {refusal}"
        );
        assert!(login_method(&app, "corp-sso").is_none());
    }
    for good in [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
        "https://busbar.example",
    ] {
        let built = login(&native_hosted_login()).expect("builds");
        let app = app_with(built, Some(good));
        bind(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN))
            .unwrap_or_else(|refusal| panic!("public_url {good} refused: {refusal}"));
    }
}

/// Design-review condition (1), doctor ruling on R4: the only origins a redirect login may send
/// the browser to are those of the settings that configure the authorization endpoint
/// (`authorize_base`, `authorization_endpoint`, `authorize_url`), each an absolute `https` URL (or
/// `http` on a loopback host) with no user info. Any other URL setting (an OIDC `issuer`, which is
/// not an authorization endpoint, an `api_base`, a token endpoint, a JWKS URL, a plugin's
/// `answer_url`) never qualifies, nor does a nested value.
#[test]
fn the_declared_authorize_origins_are_the_authorization_endpoint_origins_only() {
    let cfg = native_hosted_login_with(busbar_contract::json::json!({
        "authorize_base": "https://GitHub.example/",
        "issuer": "https://issuer.example/tenant/v2.0",
        "authorization_endpoint": "https://login.example/tenant/oauth2/authorize?p=1",
        "authorize_url": "http://127.0.0.1:9000/authorize",
        "api_base": "https://api.github.example",
        "token_endpoint": "https://token.example/token",
        "jwks_url": "http://127.0.0.1:9001/keys",
        "answer_url": "https://evil.example/authorize",
        "client_id": "busbar",
        "client_secret": { "env": "IDP_SECRET" },
        "nested": { "authorization_endpoint": "https://nested.example/" },
        "scopes": ["https://scope.example/read"],
    }));
    let methods = login(&cfg).expect("builds");
    let method = methods.methods.get("corp-sso").expect("a login method");
    let mut origins: Vec<&str> = method.authorize_origins.iter().map(|o| &**o).collect();
    origins.sort_unstable();
    assert_eq!(
        origins,
        [
            "http://127.0.0.1:9000",
            "https://github.example",
            "https://login.example",
        ],
        "one origin per authorization-endpoint setting; issuer, api_base, token, JWKS, answer_url \
         and nested values ignored"
    );
    for refused in [
        "http://insecure.example/authorize",
        "https://user:pass@creds.example/",
        "/authorize",
    ] {
        let cfg =
            native_hosted_login_with(busbar_contract::json::json!({ "authorize_url": refused }));
        let methods = login(&cfg).expect("builds");
        let method = methods.methods.get("corp-sso").expect("a login method");
        assert!(
            method.authorize_origins.is_empty(),
            "{refused} declared an origin: {:?}",
            method.authorize_origins
        );
    }
}

/// Bind `app`'s one method `corp-sso` to `opened` and require it LEFT UNSERVED, not refused: the
/// generation binds (Ok), `corp-sso` is the one unserved method, it is absent from the chooser,
/// and exactly one WARN carries `BUSBAR-3177` and the line the bind returns. The line.
fn unserved_line(app: &crate::state::App, opened: &OpenedAuth) -> String {
    let (bound, warned) = warnings_of(|| bind(app, opened));
    let bound = bound.unwrap_or_else(|refusal| {
        panic!("a login with no pinned origin refused the generation: {refusal}")
    });
    let [(name, line)] = bound.unserved.as_slice() else {
        panic!("one unserved login expected: {bound:?}");
    };
    assert_eq!(name, "corp-sso", "the unserved login is named");
    assert!(
        login_method(app, "corp-sso").is_none(),
        "an unserved login is absent from the chooser"
    );
    let about: Vec<&String> = warned
        .iter()
        .filter(|warn| warn.contains("identity-providers.corp-sso.browser_login"))
        .collect();
    assert_eq!(
        about.len(),
        1,
        "one warn for the unserved login: {warned:?}"
    );
    assert!(
        about[0].contains("BUSBAR-3177") && about[0].contains(line.as_str()),
        "the warn carries the code and the bind's line: {about:?} / {line}"
    );
    line.clone()
}

/// Design-review condition (1), FIX ROUND 6: a redirect login whose provider settings name no
/// identity-provider origin has nowhere core may send the browser, so it is left unserved (warned
/// under BUSBAR-3177, saying what to set) and the generation is not refused. A credential login
/// sends the browser nowhere and binds without one.
#[test]
fn a_redirect_login_whose_settings_declare_no_origin_is_left_unserved() {
    let built = login(&native_hosted_login_with(
        busbar_contract::json::json!({ "client_id": "busbar" }),
    ))
    .expect("builds");
    let app = app_with(built, Some("https://busbar.example"));
    let line = unserved_line(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN));
    assert!(
        line.starts_with("BUSBAR-3177: identity-providers.corp-sso.browser_login: ")
            && line.contains("https"),
        "the line names the code, the key and the rule: {line}"
    );

    let built = login(&native_hosted_login_with(
        busbar_contract::json::json!({ "client_id": "busbar" }),
    ))
    .expect("builds");
    let app = app_with(built, Some("https://busbar.example"));
    let bound = bind_offering_credential(&app, &opened(FB_LOGIN_CREDENTIAL, M_LOGIN))
        .unwrap_or_else(|refusal| panic!("a credential login refused: {refusal}"));
    assert!(
        bound.unserved.is_empty(),
        "a credential login is served: {bound:?}"
    );
    assert!(login_method(&app, "corp-sso").is_some());
}

/// FINISH-g4-plugin-login R4, FIX ROUND 6: a GitHub provider that leaves `authorize_base` unset
/// (the plugin defaults it to `https://github.com`) declares only its `api_base` origin. That
/// origin is not where the browser signs in, so every begin would be refused (502). Core never
/// accepts an origin the plugin names at run time: with no pin, the login is left unserved under
/// BUSBAR-3177, naming `authorize_base`.
#[test]
fn a_github_redirect_login_without_authorize_base_is_left_unserved_naming_it() {
    let built = login(&native_hosted_login_with(busbar_contract::json::json!({
        "client_id": "busbar",
        "client_secret": { "env": "GITHUB_SECRET" },
        "api_base": "https://api.github.com",
    })))
    .expect("builds");
    let app = app_with(built, Some("https://busbar.example"));
    let line = unserved_line(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN));
    assert!(
        line.contains(": identity-providers.corp-sso.browser_login: ")
            && line.contains("hosted login for provider corp-sso needs its authorization endpoint set explicitly"),
        "the line names the provider and the missing authorization endpoint: {line}"
    );
}

/// R4: with `authorize_base` set explicitly, the same GitHub provider binds.
#[test]
fn a_github_redirect_login_with_authorize_base_binds() {
    let built = login(&native_hosted_login_with(busbar_contract::json::json!({
        "client_id": "busbar",
        "api_base": "https://api.github.com",
        "authorize_base": "https://github.com",
    })))
    .expect("builds");
    let app = app_with(built, Some("https://busbar.example"));
    bind(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN))
        .unwrap_or_else(|refusal| panic!("GitHub with authorize_base refused: {refusal}"));
    assert!(login_method(&app, "corp-sso").is_some());
}

/// R4, no regression: OIDC and OAuth providers that declare their `authorization_endpoint` still
/// bind.
#[test]
fn oidc_and_oauth_redirect_logins_that_declare_their_authorization_endpoint_bind() {
    for settings in [
        busbar_contract::json::json!({
            "client_id": "busbar",
            "issuer": "https://login.example/tenant/v2.0",
            "authorization_endpoint": "https://login.example/tenant/oauth2/authorize",
        }),
        busbar_contract::json::json!({
            "client_id": "busbar",
            "authorization_endpoint": "https://idp.example/authorize",
            "token_endpoint": "https://idp.example/token",
        }),
    ] {
        let built = login(&native_hosted_login_with(settings.clone())).expect("builds");
        let app = app_with(built, Some("https://busbar.example"));
        bind(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN))
            .unwrap_or_else(|refusal| panic!("{settings} refused: {refusal}"));
    }
}

/// Design-review condition (7): hosted login keys its login cookie, the sealed plugin STATE and the
/// attempt limiter from `auth.signing_key`. Without it each node would key them with its own random
/// key (a callback landing on another node fails) and no self-serve key could be issued, so a
/// `browser_login` without a signing key refuses the build and names the key to set. An explicit
/// keyless declaration is no signing key.
#[test]
fn hosted_login_without_a_signing_key_is_refused() {
    for signing_key in [None, Some(crate::config::SecretRef::none())] {
        let mut cfg = native_hosted_login();
        let keyless = signing_key.is_some();
        cfg.signing_key = signing_key;
        let Err(refusal) = login(&cfg) else {
            panic!("a browser_login with no signing key built (keyless declaration: {keyless})");
        };
        assert!(
            refusal.contains(": identity-providers.corp-sso.browser_login: ")
                && refusal.contains("auth.signing_key"),
            "the refusal names the provider and the key to set: {refusal}"
        );
    }
    let mut verifier_only = native_hosted_login();
    verifier_only.signing_key = None;
    if let Some(method) = verifier_only.methods.get_mut("corp-sso") {
        method.browser_login = None;
    }
    login(&verifier_only).expect("a provider with no browser_login needs no signing key");
}

/// FINISH-g4 (10): every hosted-login build and bind refusal carries its published code and the
/// link to its page: `public_url` (BUSBAR-3179), `auth.signing_key` (BUSBAR-3182), a redirect
/// login with no authorization origin (BUSBAR-3177), and an image or instance that cannot serve the
/// login (BUSBAR-3178).
#[test]
fn every_hosted_login_build_and_bind_refusal_carries_its_published_code() {
    fn coded(refusal: &str, code: &str) {
        assert!(
            refusal.starts_with(&format!(
                "{code}: identity-providers.corp-sso.browser_login: "
            )) && refusal.ends_with(&format!(
                ". See https://getbusbar.com/docs/1.6/errors/{code}"
            )),
            "the refusal carries {code} and its page: {refusal}"
        );
    }

    let app = app_with(
        login(&native_hosted_login()).expect("builds"),
        Some("http://example.com"),
    );
    let Err(refusal) = bind(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN)) else {
        panic!("an http public_url bound a hosted login");
    };
    coded(&refusal, "BUSBAR-3179");

    let mut keyless = native_hosted_login();
    keyless.signing_key = None;
    let Err(refusal) = login(&keyless) else {
        panic!("a browser_login with no signing key built");
    };
    coded(&refusal, "BUSBAR-3182");

    let app = app_with(
        login(&native_hosted_login_with(
            busbar_contract::json::json!({ "client_id": "busbar" }),
        ))
        .expect("builds"),
        Some("https://busbar.example"),
    );
    let line = unserved_line(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN));
    coded(&line, "BUSBAR-3177");

    let app = app_with(
        login(&native_hosted_login()).expect("builds"),
        Some("https://busbar.example"),
    );
    let Err(refusal) = bind(&app, &opened(0, M_VERIFY)) else {
        panic!("an image that declares no login bound");
    };
    coded(&refusal, "BUSBAR-3178");
    let app = app_with(
        login(&native_hosted_login()).expect("builds"),
        Some("https://busbar.example"),
    );
    let Err(refusal) = bind_native_logins(&app, std::iter::empty()) else {
        panic!("a method with no opened instance bound");
    };
    coded(&refusal, "BUSBAR-3178");
}

/// FINISH-g4 round 4 (5), FIX ROUND 6: an OIDC issuer is not an authorization endpoint (the
/// discovered endpoint may sit on another origin, and every sign-in would then be refused 502), so
/// a redirect provider whose settings name only its `issuer` declares no authorization origin and
/// has no pin: that login is left unserved (an upgraded issuer-only 1.5.5 config still boots),
/// warned under BUSBAR-3177 naming `authorization_endpoint` and never offering `issuer`.
#[test]
fn an_oidc_redirect_login_naming_only_its_issuer_is_left_unserved_naming_authorization_endpoint() {
    let built = login(&native_hosted_login_with(busbar_contract::json::json!({
        "client_id": "busbar",
        "issuer": "https://idp.example",
    })))
    .expect("builds");
    let method = built.methods.get("corp-sso").expect("a login method");
    assert!(
        method.authorize_origins.is_empty(),
        "an issuer declares no authorization origin: {:?}",
        method.authorize_origins
    );
    let app = app_with(built, Some("https://busbar.example"));
    let line = unserved_line(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN));
    assert!(
        line.starts_with("BUSBAR-3177: identity-providers.corp-sso.browser_login: ")
            && line.contains("needs its authorization endpoint set explicitly"),
        "the line is BUSBAR-3177 and names the authorization endpoint to set: {line}"
    );
    assert!(
        !line.contains("issuer"),
        "the line never offers the issuer as an authorization endpoint: {line}"
    );
}

/// Hosted credential (form) sign-in, LDAP's, is offered ([`CREDENTIAL_LOGIN_OFFERED`]): the
/// production bind binds a credential login image as a hosted login, and a redirect login is
/// unaffected. The gate itself still holds: the bind with credential sign-in not offered refuses
/// the image under BUSBAR-3178, naming the provider, and binds nothing.
#[test]
fn a_credential_login_image_binds_as_hosted_login_and_the_not_offered_bind_still_refuses() {
    const {
        assert!(
            crate::auth::login::CREDENTIAL_LOGIN_OFFERED,
            "hosted credential sign-in is offered"
        );
    }
    let built = login(&native_hosted_login()).expect("builds");
    let app = app_with(built, Some("https://busbar.example"));
    bind(&app, &opened(FB_LOGIN_CREDENTIAL, M_LOGIN)).expect("a credential login image binds");
    assert!(
        login_method(&app, "corp-sso").is_some(),
        "the form is offered"
    );

    let built = login(&native_hosted_login()).expect("builds");
    let app = app_with(built, Some("https://busbar.example"));
    let opened_credential = opened(FB_LOGIN_CREDENTIAL, M_LOGIN);
    let Err(refusal) = crate::off_path::auth::login::bind(
        &app.login_methods,
        app.public_url.as_deref(),
        std::iter::once(("corp-sso", &opened_credential)),
        false,
    ) else {
        panic!("a credential login image bound with credential sign-in not offered");
    };
    assert!(
        refusal.starts_with("BUSBAR-3178: identity-providers.corp-sso.browser_login: ")
            && refusal.contains("credential"),
        "the refusal is BUSBAR-3178, names the provider and the credential login: {refusal}"
    );
    assert!(
        login_method(&app, "corp-sso").is_none(),
        "no form is offered"
    );

    let built = login(&native_hosted_login()).expect("builds");
    let app = app_with(built, Some("https://busbar.example"));
    bind(&app, &opened(FB_LOGIN_REDIRECT, M_LOGIN)).expect("a redirect login still binds");
}

/// Designer 2B (round 5, smaller 6): one loopback rule. An authorization endpoint over `http`
/// declares its origin on the same loopback hosts the `public_url` and `Location` checks accept
/// (`crate::auth::login::loopback_http_host`: 127.0.0.0/8, `::1`, `localhost`), and on no other.
#[test]
fn the_declared_authorize_origins_take_the_one_loopback_rule() {
    for (endpoint, origin) in [
        (
            "http://localhost:9000/authorize",
            Some("http://localhost:9000"),
        ),
        (
            "http://127.0.0.2:9000/authorize",
            Some("http://127.0.0.2:9000"),
        ),
        ("http://[::1]:9000/authorize", Some("http://[::1]:9000")),
        ("http://localhost.evil.example/authorize", None),
        ("http://10.0.0.1/authorize", None),
    ] {
        let cfg =
            native_hosted_login_with(busbar_contract::json::json!({ "authorize_url": endpoint }));
        let methods = login(&cfg).expect("builds");
        let method = methods.methods.get("corp-sso").expect("a login method");
        let declared: Vec<&str> = method.authorize_origins.iter().map(|o| &**o).collect();
        assert_eq!(
            declared,
            origin.into_iter().collect::<Vec<_>>(),
            "{endpoint} declares the loopback rule's origin"
        );
    }
}

/// 2B-features 19:02 J2: the pin is decided by the ONE origin function the begin's `Location`
/// check reads: an authorization endpoint spelled with four slashes, a %-encoded host or an
/// upper-case scheme pins the origin that parser reads, and one carrying user info pins none.
#[test]
fn the_pin_reads_the_spellings_the_location_check_reads() {
    for (endpoint, origin) in [
        (
            "https:////idp.example/authorize",
            Some("https://idp.example"),
        ),
        (
            "https://idp%2Eexample/authorize",
            Some("https://idp.example"),
        ),
        (
            "HTTPS://IDP.example:443/authorize",
            Some("https://idp.example"),
        ),
        ("https://user@idp.example/authorize", None),
        ("https://:pass@idp.example/authorize", None),
    ] {
        let cfg =
            native_hosted_login_with(busbar_contract::json::json!({ "authorize_url": endpoint }));
        let methods = login(&cfg).expect("builds");
        let method = methods.methods.get("corp-sso").expect("a login method");
        let declared: Vec<&str> = method.authorize_origins.iter().map(|o| &**o).collect();
        assert_eq!(
            declared,
            origin.into_iter().collect::<Vec<_>>(),
            "{endpoint} pins the one origin function's reading"
        );
    }
}

/// A writer the warnings a closure raises are captured into.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| std::io::Error::other("the capture lock is poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What `f` returns, and the WARN lines it raised (each with its `diag` field).
fn warnings_of<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .without_time()
            .with_target(false)
            .with_ansi(false)
            .with_writer(move || writer.clone()),
    );
    let out = tracing::subscriber::with_default(subscriber, f);
    let bytes = captured
        .0
        .lock()
        .map(|bytes| bytes.clone())
        .unwrap_or_default();
    let lines = String::from_utf8_lossy(&bytes)
        .lines()
        .filter(|line| line.contains("WARN"))
        .map(str::to_owned)
        .collect();
    (out, lines)
}

/// Two hosted logins: `corp-sso` naming its `authorization_endpoint`, and `issuer-only`, an
/// upgraded 1.5.5 OIDC provider naming only its `issuer` (no authorization origin).
fn one_bindable_one_issuer_only() -> AuthCfg {
    let mut cfg = native_hosted_login_with(busbar_contract::json::json!({
        "client_id": "busbar",
        "authorization_endpoint": "https://login.example/authorize",
    }));
    cfg.methods.insert(
        "issuer-only".into(),
        AuthMethodCfg {
            module: "native-op".into(),
            browser_login: Some(crate::config::BrowserLoginCfg {
                max_failures: None,
                failure_window: None,
            }),
            settings: settings_of(busbar_contract::json::json!({
                "client_id": "busbar",
                "issuer": "https://idp.example",
            })),
        },
    );
    cfg
}

/// FIX ROUND 6 (designer 2B-features 16:16 (ii), 2B 15:31 item 4, 2A-move R8 and R9): a hosted
/// login that cannot be bound (here an issuer-only OIDC provider: no authorization origin, so no
/// pin) leaves ONLY ITSELF unserved. The generation is not refused (boot and reload go on), the
/// other login binds and is shown, the unbindable one is absent from the chooser and its begin
/// never enters a plugin, and exactly one WARN names the instance and its published code.
#[tokio::test]
async fn one_unbindable_hosted_login_leaves_only_itself_unserved_and_the_generation_boots() {
    let built = login(&one_bindable_one_issuer_only()).expect("builds");
    let app = app_with(built, Some("https://busbar.example"));
    let served = opened(FB_LOGIN_REDIRECT, M_VERIFY | M_LOGIN);
    let unbindable = opened(FB_LOGIN_REDIRECT, M_VERIFY | M_LOGIN);
    let (bound, warned) = warnings_of(|| {
        bind_native_logins(
            &app,
            [("corp-sso", &served), ("issuer-only", &unbindable)].into_iter(),
        )
    });
    if let Err(refusal) = bound {
        panic!("one unbindable hosted login refused the whole generation: {refusal}");
    }
    let shown: Vec<String> = login_methods(&app).map(|view| view.name).collect();
    assert_eq!(
        shown,
        ["corp-sso"],
        "only the bindable login is in the chooser"
    );
    assert!(
        login_method(&app, "corp-sso").is_some(),
        "the other login serves"
    );
    assert!(
        login_method(&app, "issuer-only").is_none(),
        "the unbindable login is absent"
    );
    assert_eq!(
        crate::auth::login::LoginRoutes::of(&app).browser,
        crate::auth::login::BrowserRoute::Flow,
        "GET /auth/token mounts the hosted flow for the served login"
    );
    assert_eq!(
        begin_redirect_judged(
            &app,
            "issuer-only",
            "https://busbar.example/auth/token",
            "state-key",
            "nonce",
        )
        .await
        .err(),
        Some(LoginJudged::NotRun),
        "the unserved login's begin never enters a plugin"
    );
    let about: Vec<&String> = warned
        .iter()
        .filter(|line| line.contains("identity-providers.issuer-only.browser_login"))
        .collect();
    assert_eq!(
        about.len(),
        1,
        "one warn for the unserved login: {warned:?}"
    );
    assert!(
        about[0].contains("BUSBAR-3177")
            && about[0].contains("needs its authorization endpoint set explicitly"),
        "the warn carries the published code and what to set: {about:?}"
    );
    assert!(
        !warned.iter().any(|line| line.contains("corp-sso")),
        "no warn names the served login: {warned:?}"
    );
}

/// FIX ROUND 6: `--validate` says which hosted login boot will leave unserved for want of an
/// authorization origin, under the same published code, and names no login that has one.
#[test]
fn validate_names_the_hosted_login_left_unserved_for_want_of_an_authorization_origin() {
    let cfg = one_bindable_one_issuer_only();
    let lines = crate::auth::login::unserved_at_validate(Some(&cfg), &described_redirect);
    assert_eq!(
        lines.len(),
        1,
        "one line, for the issuer-only login: {lines:?}"
    );
    assert!(
        lines[0].starts_with("BUSBAR-3177: identity-providers.issuer-only.browser_login: ")
            && lines[0].contains("needs its authorization endpoint set explicitly"),
        "the line carries the code, the instance and what to set: {lines:?}"
    );
    assert!(
        crate::auth::login::unserved_at_validate(None, &described_redirect).is_empty(),
        "no auth block, no line"
    );
}

/// What `--validate` reads of an image without opening it, for a redirect login image: its
/// D_METHODS and describe facts.
fn described_redirect(_module: &str) -> Option<(u64, u64)> {
    Some((M_VERIFY | M_LOGIN, FB_LOGIN_REDIRECT))
}

/// FIX ROUND 6 PT1: `--validate` says BUSBAR-3177 only for a REDIRECT login with no pinned origin,
/// as the bind does, judged by the image's describe (no instance is opened). A credential login
/// needs no authorization endpoint and gets no line; a login whose image `--validate` cannot
/// describe gets "origin decided at open (not known to --validate)", never a wrong 3177.
#[test]
fn validate_says_3177_only_for_a_redirect_login_and_never_guesses_a_login_kind() {
    let mut cfg = native_hosted_login_with(busbar_contract::json::json!({ "client_id": "busbar" }));
    for (name, module) in [("ldap", "ldap-image"), ("unknown", "unknown-image")] {
        cfg.methods.insert(
            name.into(),
            AuthMethodCfg {
                module: module.into(),
                browser_login: Some(crate::config::BrowserLoginCfg {
                    max_failures: None,
                    failure_window: None,
                }),
                settings: settings_of(
                    busbar_contract::json::json!({ "url": "ldaps://ldap.example" }),
                ),
            },
        );
    }
    let described = |module: &str| match module {
        "native-op" => Some((M_VERIFY | M_LOGIN, FB_LOGIN_REDIRECT)),
        "ldap-image" => Some((M_VERIFY | M_LOGIN, FB_LOGIN_CREDENTIAL)),
        _ => None,
    };
    let lines = crate::auth::login::unserved_at_validate(Some(&cfg), &described);
    assert_eq!(
        lines.len(),
        2,
        "the redirect and the undescribed login: {lines:?}"
    );
    assert!(
        lines[0].starts_with("BUSBAR-3177: identity-providers.corp-sso.browser_login: "),
        "the redirect login with no pin gets the bind's line: {lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("identity-providers.ldap.")),
        "a credential login gets no authorization-endpoint line: {lines:?}"
    );
    assert_eq!(
        lines[1],
        "identity-providers.unknown.browser_login: origin decided at open (not known to \
         --validate)",
        "an image --validate cannot describe is not guessed: {lines:?}"
    );
}
