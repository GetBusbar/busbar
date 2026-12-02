// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use indexmap::IndexMap;

use busbar_contract::auth::{
    BeginLogin, FieldKind, LoginField, LoginForm, LoginKind, LoginOutcome, Principal,
};
use busbar_contract::auth_calls::{LoginCallback, RejectHint};
use busbar_contract::redacted::Secret;
use busbar_plugin_sdk::auth::{LOGIN_BEGIN, LOGIN_COMPLETE, LOGIN_CREDENTIAL};
use busbar_plugin_sdk::fail::CallError;
use busbar_ports::auth::{AuthPort, LoginAnswer, LoginIn};
use busbar_ports::{CallCx, PortError};

use super::login_facts::{login_failure, offers};
use super::login_seal::{binding, seal_key};
use super::native_chain::OpenedAuth;
use super::self_keys::{
    admit_identified_self_mint, issue_key, DeterministicEd25519Keys, ExchangeError,
    HandleProvisioner, SelfMint,
};
use crate::diagnostics::{
    diag_debug, diag_warn, LOGIN_AUTHORIZE_ORIGIN_REFUSED, LOGIN_OFFLOAD_SATURATED,
    LOGIN_PLUGIN_PANICKED,
};
use crate::state::{App, AppHandle};

/// The admitted native auth image a hosted-login method signs in through: the opened instance's
/// port and the login kind its describe facts state, bound once per generation by
/// [`bind_native_logins`].
pub(crate) struct NativeDoor {
    pub(crate) port: Arc<dyn AuthPort>,
    pub(crate) kind: LoginKind,
    /// The generation's `public_url` as the bind checked it (an absolute `https` URL, `http` only
    /// for a loopback host, no user info): a bound method has one, so no hosted-login step reads
    /// the optional field again.
    pub(crate) public_url: Arc<str>,
    /// THE PIN: the only origins (`scheme://host[:port]`, as [`url::Origin::ascii_serialization`]
    /// spells them) this door's redirect login may send a browser to, decided once at bind by the
    /// one origin function (`off_path::auth::login::pinned_redirect_origins`). The begin's
    /// `Location` check reads only this ([`Self::pins_origin_of`]); no setting is parsed again.
    /// A bound redirect door's pin is never empty: a redirect login with none is left unserved.
    pub(crate) redirect_origins: Arc<[Box<str>]>,
}

impl NativeDoor {
    /// Whether `url` is on an origin this door's pin holds, read by the one origin function that
    /// decided the pin ([`redirect_origin`]): a URL it refuses (user info, plaintext off loopback)
    /// is on no pinned origin.
    fn pins_origin_of(&self, url: &str) -> bool {
        redirect_origin(url).is_some_and(|origin| {
            self.redirect_origins
                .iter()
                .any(|pinned| **pinned == *origin)
        })
    }
}

/// THE ONE ORIGIN FUNCTION of hosted login (2B-features 19:02 J2): the origin
/// (`scheme://host[:port]`, as [`url::Origin::ascii_serialization`] spells it) a browser sent to
/// `url` lands on, when hosted login may send one there: an absolute `https` URL, or `http` only
/// on a loopback host ([`loopback_http_host`]), with no user info; `None` for anything else. The
/// pin (the provider's authorization-endpoint settings, read at build into
/// `LoginMethod::authorize_origins`) and the begin's `Location` check
/// (`NativeDoor::pins_origin_of`) both read through it, so every spelling (four slashes, a
/// %-encoded host, an upper-case scheme, a spelled default port) is read alike at both ends.
#[must_use]
pub fn redirect_origin(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let allowed = match (parsed.scheme(), parsed.host_str()) {
        ("https", Some(_)) => true,
        ("http", Some(host)) => loopback_http_host(host),
        _ => false,
    };
    allowed.then(|| parsed.origin().ascii_serialization())
}

/// What binding one generation's hosted-login methods came to, login by login
/// ([`bind_native_logins`]): every method not named here is bound and served.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BoundLogins {
    /// Each method left unserved this generation, in config order: its name and the coded line
    /// (BUSBAR-3177) the bind warned for it. It is absent from the chooser and its begin never
    /// enters a plugin; the generation serves.
    pub unserved: Vec<(String, String)>,
}

/// One resolved hosted-login method (`identity-providers.<name>` with a `browser_login` block)
/// whose module an admitted native auth image answers. The build makes it with an EMPTY door; the
/// composition root binds the generation's opened instance to it before the generation serves
/// ([`bind_native_logins`]). An unbound method is hidden and every step on it answers
/// [`LoginJudged::NotRun`]: the plugin is never entered.
#[derive(Clone)]
pub(crate) struct LoginMethod {
    /// `true` ⇒ this method has a `browser_login` block and renders a button (and accepts `begin`).
    pub(crate) has_button: bool,
    /// The opened instance this method signs in through; empty until the root binds it.
    pub(crate) door: Arc<OnceLock<NativeDoor>>,
    /// The credential form this method declares (core's own: [`core_login_form`]), kept
    /// server-side so a submission is canonicalised against what core asked for, never against
    /// what the browser (or a forged cookie) sent. Lives on this generation's method, so a reload
    /// drops it.
    pub(crate) form: Arc<RwLock<Option<LoginForm>>>,
    /// The origins the provider's own settings declare for its authorization endpoint
    /// (`authorize_base`, `authorization_endpoint` or `authorize_url`; `https`, `http` only on a
    /// loopback host: 127.0.0.0/8, `::1`, `localhost`), read once at build. No other setting
    /// qualifies, a discovery `issuer` included. This is a SOURCE of the pin, not the pin: the bind's
    /// one origin function decides the pin from it ([`NativeDoor::redirect_origins`]), and a
    /// redirect login whose pin is empty is left unserved; an authorization URL off the pin is
    /// refused at BEGIN.
    pub(crate) authorize_origins: Arc<[Box<str>]>,
    /// Set by the bind when it leaves this login UNSERVED (BUSBAR-3177: a redirect login with no
    /// pinned origin): decided once per generation, so a begin on it answers that published code
    /// ([`login_unserved`]) and never asks why it has no door.
    pub(crate) unserved: Arc<OnceLock<()>>,
}

impl LoginMethod {
    /// A method with a button, an empty door and no declared origin.
    pub(crate) fn unbound() -> Self {
        Self {
            has_button: true,
            door: Arc::default(),
            form: Arc::default(),
            authorize_origins: Arc::from(Vec::new()),
            unserved: Arc::default(),
        }
    }
}

/// The resolved hosted-login map — insertion-ordered (config order = button order), keyed by the
/// method/module name. Built on boot AND reload in `build_app_from_config`.
#[derive(Clone)]
pub(crate) struct LoginMethods {
    pub(crate) methods: IndexMap<String, LoginMethod>,
}

const LOGIN_OFFLOAD_MAX_INFLIGHT: usize = 16;

const LOGIN_OFFLOAD_WAIT: Duration = Duration::from_secs(5);

/// How long one login step may run in the plugin, ENFORCED by `run_door` (the browser request
/// carries no deadline of core's; the caller-connection callback's).
const LOGIN_STEP_DEADLINE: Duration = Duration::from_secs(30);

/// The names of core's credential form, the only fields a credential login forwards.
const USERNAME: &str = "username";
const PASSWORD: &str = "password";

static LOGIN_OFFLOAD_PERMITS: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(LOGIN_OFFLOAD_MAX_INFLIGHT));

async fn login_permit(
    method: &str,
    op: &'static str,
) -> Option<tokio::sync::SemaphorePermit<'static>> {
    static LOGIN_OFFLOAD_SATURATED_WARNED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    match tokio::time::timeout(LOGIN_OFFLOAD_WAIT, LOGIN_OFFLOAD_PERMITS.acquire()).await {
        Ok(Ok(p)) => {
            LOGIN_OFFLOAD_SATURATED_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
            Some(p)
        }

        _ => {
            if !LOGIN_OFFLOAD_SATURATED_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                diag_warn!(
                    LOGIN_OFFLOAD_SATURATED,
                    method = %method, op,
                    "login plugin offload could not be started within {LOGIN_OFFLOAD_WAIT:?} \
                     ({LOGIN_OFFLOAD_MAX_INFLIGHT} already in flight); a login plugin is not \
                     returning. Rejecting (fail-closed) rather than completing a login it never ran."
                );
            } else {
                diag_debug!(
                    LOGIN_OFFLOAD_SATURATED,
                    method = %method, op,
                    "login plugin offload could not be started within {LOGIN_OFFLOAD_WAIT:?} \
                     ({LOGIN_OFFLOAD_MAX_INFLIGHT} already in flight); a login plugin is not \
                     returning. Rejecting (fail-closed) rather than completing a login it never ran."
                );
            }
            None
        }
    }
}

/// A step of the hosted flow's legacy shape. A native door is driven by [`begin_redirect`],
/// [`complete_redirect`] and the credential limiter instead; [`login_step`] answers only a
/// credential method's BEGIN (core's form).
pub enum LoginStep {
    Begin(BeginLogin),

    Complete(LoginCallback),
}

/// What one login step came to, as only the kernel can tell it: the plugin was NEVER ENTERED (no
/// offload permit inside the wait, or no such method), it FAULTED, or it answered. A redirect
/// BEGIN folds the first two into an `Outage` ([`begin_redirect`]); the attempt limiter must not
/// fold them, because it refunds an attempt the directory never judged and keeps one it may have.
#[derive(Debug, Clone, PartialEq)]
pub enum LoginJudged {
    /// Core knows the plugin was never entered.
    NotRun,
    /// The plugin broke its contract (a caught panic); its answer is discarded.
    Faulted,
    /// The plugin's own answer.
    Plugin(LoginOutcome),
}

fn finish_door_login(
    method: &str,
    op: &'static str,
    faulted: bool,
    outcome: LoginOutcome,
) -> LoginOutcome {
    if faulted {
        diag_warn!(LOGIN_PLUGIN_PANICKED, method = %method, op, error = "the login plugin faulted", "login plugin call panicked; rejecting (fail-closed)");
        return LoginOutcome::Reject;
    }
    outcome
}

/// The bound door of `method`; `None` when there is no such method or it is not bound.
fn bound_door<'a>(app: &'a App, method: &str) -> Option<&'a NativeDoor> {
    app.login_methods.methods.get(method)?.door.get()
}

/// One login step through `port`, under an offload permit and core's deadline: the plugin's
/// answer, or `Err(NotRun)` (no permit inside the wait: the plugin was never entered) or
/// `Err(Faulted)` (it panicked, or its call faulted: its answer is discarded), or
/// `Err(Plugin(Outage))` (it did not answer by the deadline: it is dropped and the permit freed).
async fn run_door(
    method: &str,
    op: &'static str,
    port: &dyn AuthPort,
    step: LoginIn<'_>,
) -> Result<Result<LoginAnswer, PortError>, LoginJudged> {
    let Some(permit) = login_permit(method, op).await else {
        return Err(LoginJudged::NotRun);
    };
    // The step's one monotonic clock reading, handed to the plugin; core's deadline from it.
    let mono_ns = crate::store::monotonic_ns();
    let cx = CallCx {
        deadline: busbar_contract::mono_instant::instant_at(mono_ns) + LOGIN_STEP_DEADLINE,
        request_id: 0,
        stack: Default::default(),
        mono_ns,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    // Core ENFORCES the deadline it hands the plugin: a plugin that never answers (a wedged bind,
    // an IdP round-trip that hangs) is dropped at it, so it cannot hold one of the node's few
    // permits for ever. Its caller gets the fixed outage refusal (503, retryable); the attempt is
    // kept, since the plugin was entered.
    let answer = tokio::time::timeout(
        LOGIN_STEP_DEADLINE,
        futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(async move {
            port.login(cx, step).await
        })),
    )
    .await;
    drop(permit);
    let Ok(answer) = answer else {
        crate::cold::auth::login::step_deadline_passed(method, op, LOGIN_STEP_DEADLINE);
        return Err(LoginJudged::Plugin(LoginOutcome::Outage {
            retry_after_secs: None,
        }));
    };
    match answer {
        Ok(Err(PortError::Call(CallError::Fault(_)))) | Err(_) => {
            let _ = finish_door_login(method, op, true, LoginOutcome::Reject);
            Err(LoginJudged::Faulted)
        }
        Ok(answer) => Ok(answer),
    }
}

/// A COMPLETE or CREDENTIAL answer judged: an identity signs in; a Redirect or a Grant is no
/// answer to it (Reject); a port error maps through [`login_failure`].
fn identified(answer: Result<Result<LoginAnswer, PortError>, LoginJudged>) -> LoginJudged {
    match answer {
        Err(judged) => judged,
        Ok(Ok(LoginAnswer::Identity(identity))) => LoginJudged::Plugin(LoginOutcome::Identify(
            super::principal_of_identity(&identity),
        )),
        Ok(Ok(LoginAnswer::Redirect { .. } | LoginAnswer::Grant(_))) => {
            LoginJudged::Plugin(LoginOutcome::Reject)
        }
        Ok(Err(error)) => LoginJudged::Plugin(login_failure(&error)),
    }
}

impl std::fmt::Debug for LoginMethods {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginMethods")
            .field("methods", &self.methods.keys())
            .finish()
    }
}

fn unregistered_browser_response() -> axum::response::Response {
    use axum::response::IntoResponse;
    axum::http::StatusCode::NOT_FOUND.into_response()
}

impl LoginMethods {
    #[cfg(any(test, feature = "test-support"))]
    pub fn empty() -> Self {
        Self {
            methods: IndexMap::new(),
        }
    }
}

/// Bind this generation's opened native auth instances to its hosted-login methods, by
/// identity-provider name. Called by the composition root once the instances are open and before
/// the generation serves. A login that cannot be bound for want of a pinned origin (a redirect
/// provider whose settings name no authorization endpoint, BUSBAR-3177) is left UNSERVED: warned
/// once naming it, absent from the chooser, its begin never entering a plugin, and the generation
/// serves the others ([`BoundLogins::unserved`]). An `Err` (text naming
/// `identity-providers.<name>.browser_login`) refuses the generation for the configuration errors
/// the published codes say refuse it: a `public_url` hosted login cannot redirect to (BUSBAR-3179),
/// and an image that declares no login, invalid login facts, a held credential login, a method
/// with no opened instance or one already bound to another (BUSBAR-3178).
pub fn bind_native_logins<'a>(
    app: &App,
    opened: impl Iterator<Item = (&'a str, &'a OpenedAuth)>,
) -> Result<BoundLogins, String> {
    crate::off_path::auth::login::bind(
        &app.login_methods,
        app.public_url.as_deref(),
        opened,
        CREDENTIAL_LOGIN_OFFERED,
    )
}

/// `--validate`'s lines for the hosted logins boot will leave unserved for want of a pinned
/// origin: the line [`bind_native_logins`] warns (BUSBAR-3177), for a redirect login only.
/// Validation opens no login instance: `described(module)` is the image's describe (D_METHODS,
/// describe facts), and a module it cannot describe gets "origin decided at open (not known to
/// --validate)".
#[must_use]
pub fn unserved_at_validate(
    auth: Option<&crate::config::AuthCfg>,
    described: &dyn Fn(&str) -> Option<(u64, u64)>,
) -> Vec<String> {
    crate::off_path::auth::login::unserved_at_validate(auth, described)
}

/// Whether hosted credential (form) sign-in (a directory bind) is offered. `true`: a `browser_login` on a
/// provider whose native auth image declares a credential login binds like a redirect login, with
/// the directory-bind plugin version pinned in `scripts/ci-product-pins.json` (TLS-only bind, no user
/// enumeration, stable subject). `false` would make the bind refuse `browser_login` for every
/// credential login image (BUSBAR-3178).
pub const CREDENTIAL_LOGIN_OFFERED: bool = true;

/// Whether this generation serves a hosted credential (form) login: a bound method whose login
/// kind is credential. Only then does `POST /auth/token` enter the credential-form seam; otherwise
/// every POST is the headless exchange's, and no credential work (cookie, form body) is done for
/// it. A credential login is bound only when the bind accepted its image
/// ([`CREDENTIAL_LOGIN_OFFERED`]); the router reads this once, when it is assembled.
pub(crate) fn credential_form_served(app: &App) -> bool {
    app.login_methods.methods.values().any(|m| {
        m.door
            .get()
            .is_some_and(|door| door.kind == LoginKind::Credential)
    })
}

/// What `/auth/token` mounts for one generation, read ONCE from its bound methods when its router
/// is assembled. The composition root binds a generation's methods ([`bind_native_logins`])
/// before it builds that generation's routers, so the router carries the answer and no request
/// asks the methods again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LoginRoutes {
    /// What `GET /auth/token` is.
    pub(crate) browser: BrowserRoute,
    /// A bound credential (form) login ([`credential_form_served`]): `POST /auth/token` enters
    /// the credential-form seam in front of the headless exchange. Otherwise the exchange alone
    /// is mounted and no POST does credential work (no cookie read, no form body read).
    pub(crate) credential_form: bool,
}

/// What `GET /auth/token` mounts for one generation ([`LoginRoutes::browser`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum BrowserRoute {
    /// A bound method with a button: the hosted flow ([`seam::browser`]).
    #[default]
    Flow,
    /// No bound method: the no-login page, rendered once here for the generation's `public_url`
    /// ([`seam::no_login`]), so no request asks whether anything is configured.
    NoLogin(Arc<str>),
}

impl LoginRoutes {
    /// The routes `app`'s bound methods ask for, as they stand when its router is assembled.
    pub(crate) fn of(app: &App) -> Self {
        let browser = if login_methods(app).any(|method| method.has_button) {
            BrowserRoute::Flow
        } else {
            BrowserRoute::NoLogin(seam::no_login_page(app.public_url.as_deref()))
        };
        Self {
            browser,
            credential_form: credential_form_served(app),
        }
    }
}

/// THE LOOPBACK RULE of hosted login, the one host a plaintext `http` URL may name: a loopback IP
/// (127.0.0.0/8, `::1`; `host` may keep an IPv6 address's brackets) or `localhost` (any case).
/// `localhost` is kept because 1.5.5 shipped it for a `browser_login`'s `public_url`. The
/// `public_url` check and the `Location` a hosted login sends a browser to both read it.
#[must_use]
pub fn loopback_http_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
        || bare.eq_ignore_ascii_case("localhost")
}

/// [`bind_native_logins`] with hosted credential sign-in offered explicitly, independent of
/// [`CREDENTIAL_LOGIN_OFFERED`]: the kernel's own tests of the credential door run against it.
#[cfg(test)]
pub(crate) fn bind_native_logins_offering_credential<'a>(
    app: &App,
    opened: impl Iterator<Item = (&'a str, &'a OpenedAuth)>,
) -> Result<BoundLogins, String> {
    crate::off_path::auth::login::bind(&app.login_methods, app.public_url.as_deref(), opened, true)
}

/// One hosted-login method: its admitted presentation and login classification. Its `Debug` redacts
/// the `public_url`, as the root config's does.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginMethodView {
    /// The provider name (`identity-providers.<name>`).
    pub name: String,
    /// `true` = it has a `browser_login` block: a button, and a `begin`.
    pub has_button: bool,
    /// Provider-owned inert presentation; a native auth image states none.
    pub presentation: Option<busbar_contract::auth_calls::LoginPresentation>,
    /// Redirect or credential, as its describe facts state it.
    pub login_kind: LoginKind,
    /// The generation's `public_url` as the bind checked it: the base of the redirect address
    /// `<public_url>/auth/token` and the `base_url` the pages name.
    pub public_url: Arc<str>,
}

impl std::fmt::Debug for LoginMethodView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginMethodView")
            .field("name", &self.name)
            .field("has_button", &self.has_button)
            .field("presentation", &self.presentation)
            .field("login_kind", &self.login_kind)
            .field("public_url", &"<redacted>")
            .finish()
    }
}

fn method_view(name: &str, m: &LoginMethod) -> Option<LoginMethodView> {
    let door = m.door.get()?;
    Some(LoginMethodView {
        name: String::from(name),
        has_button: m.has_button,
        presentation: None,
        login_kind: door.kind,
        public_url: Arc::clone(&door.public_url),
    })
}

/// The configured hosted-login methods that are bound, in config (button) order, each read as it
/// stands now. An unbound method is hidden.
pub fn login_methods(app: &App) -> impl Iterator<Item = LoginMethodView> + '_ {
    app.login_methods
        .methods
        .iter()
        .filter_map(|(name, m)| method_view(name, m))
}

/// The hosted-login method `name`, when it is configured and bound.
#[must_use]
pub fn login_method(app: &App, name: &str) -> Option<LoginMethodView> {
    app.login_methods
        .methods
        .get_key_value(name)
        .and_then(|(name, m)| method_view(name, m))
}

/// Whether the hosted-login method `name` is configured and was left UNSERVED by this generation's
/// bind (BUSBAR-3177, decided once at bind: [`bind_native_logins`]). Read only where no bound
/// method answers to `name`, so a begin on it answers its published code.
#[must_use]
pub fn login_unserved(app: &App, name: &str) -> bool {
    app.login_methods
        .methods
        .get(name)
        .is_some_and(|m| m.unserved.get().is_some())
}

/// The legacy step shape: a credential method's BEGIN answers core's form ([`core_login_form`])
/// without a plugin call; every other step is refused here (a redirect method is driven by
/// [`begin_redirect`] and [`complete_redirect`], a credential submission by the limiter).
pub async fn login_step(app: &App, method: &str, step: LoginStep) -> LoginOutcome {
    match (step, bound_door(app, method)) {
        (LoginStep::Begin(_), Some(door)) if offers(door.kind, LOGIN_CREDENTIAL) => {
            LoginOutcome::Prompt(core_login_form())
        }
        _ => LoginOutcome::Reject,
    }
}

/// Where a redirect login sends the browser, and the plugin's STATE sealed for the login cookie
/// ([`super::login_seal`]): it opens only for the same method and state key.
pub struct RedirectStart {
    /// The identity provider's authorization URL, as the plugin answered it.
    pub url: String,
    /// The plugin's STATE, sealed (base64url).
    pub sealed_state: String,
}

/// Whether `redirect_uri` is `door`'s own, `<public_url>/auth/token` under the public URL its bind
/// checked: the only address a redirect login sends the identity provider's answer to (never one
/// a request names). Any other is never handed to a plugin.
fn own_redirect_uri(door: &NativeDoor, redirect_uri: &str) -> bool {
    redirect_uri.strip_prefix(&*door.public_url) == Some("/auth/token")
}

/// BEGIN of a redirect login, told apart as [`LoginJudged`] when no redirect was started.
pub(crate) async fn begin_redirect_judged(
    app: &App,
    method: &str,
    redirect_uri: &str,
    state_key: &str,
    nonce: &str,
) -> Result<RedirectStart, LoginJudged> {
    let Some(row) = app.login_methods.methods.get(method) else {
        return Err(LoginJudged::NotRun);
    };
    let Some(door) = row.door.get() else {
        return Err(LoginJudged::NotRun);
    };
    if !offers(door.kind, LOGIN_BEGIN) {
        return Err(LoginJudged::Plugin(LoginOutcome::Reject));
    }
    if !own_redirect_uri(door, redirect_uri) {
        return Err(LoginJudged::NotRun);
    }
    let step = LoginIn::Begin {
        return_to: redirect_uri,
        redirect_uri,
        state_key,
        nonce,
        connect: None,
        scope: None,
        challenge: None,
        prior_grant: None,
    };
    match run_door(method, "begin_login", &*door.port, step).await? {
        Ok(LoginAnswer::Redirect { url, state }) => {
            let url = String::from(url);
            if !door.pins_origin_of(&url) {
                // Only the origin is logged: the path and query carry the login's state and nonce.
                let origin = url::Url::parse(&url).map_or_else(
                    |_| String::from("(not an absolute URL)"),
                    |parsed| parsed.origin().ascii_serialization(),
                );
                diag_warn!(
                    LOGIN_AUTHORIZE_ORIGIN_REFUSED,
                    method = %method,
                    origin = %origin,
                    "hosted sign-in refused: the login plugin answered an authorization URL on an \
                     origin that is not the authorization endpoint the provider's settings name \
                     (identity-providers.<name>.settings: authorize_base, authorization_endpoint or \
                     authorize_url); the browser is sent nowhere"
                );
                return Err(LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed));
            }
            let Some(sealed_state) =
                seal_key(app).seal(&binding(method, state_key), state.as_slice())
            else {
                return Err(LoginJudged::Plugin(LoginOutcome::Outage {
                    retry_after_secs: None,
                }));
            };
            Ok(RedirectStart { url, sealed_state })
        }
        Ok(LoginAnswer::Identity(_) | LoginAnswer::Grant(_)) => {
            Err(LoginJudged::Plugin(LoginOutcome::Reject))
        }
        Err(error) => Err(LoginJudged::Plugin(login_failure(&error))),
    }
}

/// BEGIN of `method`'s redirect login: the plugin is handed core's `state_key` and `nonce` and the
/// `redirect_uri` (also its `return_to`); its Redirect answer is the URL to send the browser to
/// and its STATE, sealed. An identity or a grant at BEGIN is refused; a port error maps through
/// [`login_failure`]; a step that never ran (no login permit inside its wait, no bound method) or
/// faulted (a panic, a faulted call) is an `Outage` with no stated retry, as a step past core's
/// deadline is: the plugin gave no answer, so nothing declined the sign-in.
pub async fn begin_redirect(
    app: &App,
    method: &str,
    redirect_uri: &str,
    state_key: &str,
    nonce: &str,
) -> Result<RedirectStart, LoginOutcome> {
    begin_redirect_judged(app, method, redirect_uri, state_key, nonce)
        .await
        .map_err(|judged| match judged {
            LoginJudged::Plugin(outcome) => outcome,
            LoginJudged::NotRun | LoginJudged::Faulted => LoginOutcome::Outage {
                retry_after_secs: None,
            },
        })
}

/// COMPLETE of `method`'s redirect login. The sealed STATE is opened first, under the method and
/// `state_key`; one that does not open is `SecurityCheckFailed` and the plugin is not called.
/// The plugin is handed the raw callback query, its STATE, the `redirect_uri` and the login's
/// `nonce`; an identity signs in, a Redirect or a Grant is refused, a port error maps through
/// [`login_failure`]. The plugin states no reject hint.
pub async fn complete_redirect(
    app: &App,
    method: &str,
    callback_query: &str,
    sealed_state: &str,
    state_key: &str,
    nonce: &str,
    redirect_uri: &str,
) -> (LoginJudged, Option<RejectHint>) {
    let Some(door) = bound_door(app, method) else {
        return (LoginJudged::NotRun, None);
    };
    if !offers(door.kind, LOGIN_COMPLETE) {
        return (LoginJudged::Plugin(LoginOutcome::Reject), None);
    }
    if !own_redirect_uri(door, redirect_uri) {
        return (LoginJudged::NotRun, None);
    }
    let Some(state) = seal_key(app).open(&binding(method, state_key), sealed_state) else {
        return (LoginJudged::Plugin(LoginOutcome::SecurityCheckFailed), None);
    };
    let step = LoginIn::Complete {
        callback_query,
        state: state.as_slice(),
        redirect_uri,
        nonce,
        connect: None,
    };
    let answer = run_door(method, "complete_login", &*door.port, step).await;
    (identified(answer), None)
}

/// The sealed value of the field `name` of a canonical submission; the caller exposes it.
fn submitted_field<'s>(
    submitted: &'s [(String, Secret<String>)],
    name: &str,
) -> Option<&'s Secret<String>> {
    submitted
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value)
}

/// A credential submission to `method`: exactly core's two fields go to the plugin as
/// `LoginIn::Credential`. A method that offers no credential step is never called (`NotRun`: the
/// limiter refunds it); a submission without a username or with no password is declined by core.
pub(crate) async fn complete_credential(
    app: &App,
    method: &str,
    submitted: &[(String, Secret<String>)],
) -> (LoginJudged, Option<RejectHint>) {
    let Some(door) = bound_door(app, method) else {
        return (LoginJudged::NotRun, None);
    };
    if !offers(door.kind, LOGIN_CREDENTIAL) {
        return (LoginJudged::NotRun, None);
    }
    let (Some(username), Some(password)) = (
        submitted_field(submitted, USERNAME),
        submitted_field(submitted, PASSWORD),
    ) else {
        return (LoginJudged::Plugin(LoginOutcome::Reject), None);
    };
    // The views borrow `submitted`, not the seal: the grant is dropped before the plugin call.
    let (username, password) = {
        let seal = crate::seal::lend();
        (
            username.expose(&seal).as_str(),
            password.expose(&seal).as_str(),
        )
    };
    if password.is_empty() {
        return (LoginJudged::Plugin(LoginOutcome::Reject), None);
    }
    let step = LoginIn::Credential {
        username,
        password: password.as_bytes(),
    };
    let answer = run_door(method, "complete_login", &*door.port, step).await;
    (identified(answer), None)
}

/// Core's credential form: a username (Text) and a password (Password), both required. A native
/// credential image declares no form; core asks for exactly these two and forwards only them.
pub(crate) fn core_login_form() -> LoginForm {
    static FORM: std::sync::LazyLock<LoginForm> = std::sync::LazyLock::new(|| LoginForm {
        fields: vec![
            LoginField {
                name: Arc::from(USERNAME),
                label: Arc::from("Username"),
                kind: FieldKind::Text,
                required: true,
            },
            LoginField {
                name: Arc::from(PASSWORD),
                label: Arc::from("Password"),
                kind: FieldKind::Password,
                required: true,
            },
        ],
    });
    FORM.clone()
}

/// Keep the credential form `method` just declared.
pub fn remember_login_form(app: &App, method: &str, form: &LoginForm) {
    if let Some(m) = app.login_methods.methods.get(method) {
        *m.form.write().unwrap_or_else(|e| e.into_inner()) = Some(form.clone());
    }
}

/// The credential form `method` declares: core's ([`core_login_form`]), kept on this generation's
/// method. `None` unless `method` is bound and offers a credential step; no plugin is called.
pub(crate) async fn declared_login_form(app: &App, method: &str) -> Option<LoginForm> {
    let m = app.login_methods.methods.get(method)?;
    if !offers(m.door.get()?.kind, LOGIN_CREDENTIAL) {
        return None;
    }
    let mut form = m.form.write().unwrap_or_else(|e| e.into_inner());
    Some(form.get_or_insert_with(core_login_form).clone())
}

/// What [`issue_self_key`] answered: the key, or why none was issued (each its own page).
#[derive(Debug)]
pub enum SelfKeyIssue {
    /// Issued: the subject, the group the key is bound to, and the key (shown once).
    Issued {
        /// The verified subject.
        subject: String,
        /// The group the key is bound to.
        group: String,
        /// The key's secret, shown once.
        secret: busbar_contract::redacted::Secret<String>,
    },
    /// The mint ceiling refused the key this identity would mint.
    OverCeiling,
    /// The identity holds no self-serve grant.
    NoGrant,
    /// No governance to issue from.
    NoGovernance,
    /// The subject's key is disabled, or another identity provider minted it.
    Unbound,
    /// The subject's self-serve key is on hold, and why.
    Held(crate::governance::SelfMintRefusal),
    /// The mint failed.
    Failed,
}

/// The audit row of a self-serve key a sign-in issued (or, `refresh`, rotated): `self_serve.mint`
/// / applied on `subject:<subject>`, under the subject, naming the path it came `through`
/// (`login:<method>` for a hosted sign-in, the token exchange for a headless one) and its group.
/// It takes no key, so it can carry none. A refused self mint is audited by the mint itself
/// (`GovState::refuse_self_mint`), never here.
pub fn self_key_minted_row(
    subject: &str,
    group: &str,
    refresh: bool,
    through: &str,
) -> crate::audit::auditlog::AuditRowInput {
    let verb = if refresh { "rotated" } else { "issued" };
    crate::audit::auditlog::AuditRowInput {
        action: crate::off_path::governance::self_serve::SELF_SERVE_MINT_ACTION.into(),
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "x2 (2A A5/A3): one audit row per self-serve key minted (once per sign-in or token exchange that issues a key); the subject is the verified principal's id (principal_of_identity: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB), the group a configured self-serve grant, `through` a configured login module name or a constant"
            )
        )]
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_macros,
                reason = "x2 (2A A5/A3): one audit row per self-serve key minted (once per sign-in or token exchange that issues a key); the subject is the verified principal's id (principal_of_identity: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB), the group a configured self-serve grant, `through` a configured login module name or a constant"
            )
        )]
        resource: format!("subject:{subject}"),
        outcome: crate::audit_ring::OUTCOME_APPLIED.into(),
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "x2 (2A A5/A3): one audit row per self-serve key minted (once per sign-in or token exchange that issues a key); the subject is the verified principal's id (principal_of_identity: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB), the group a configured self-serve grant, `through` a configured login module name or a constant"
            )
        )]
        principal: subject.to_owned(),
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "x2 (2A A5/A3): one audit row per self-serve key minted (once per sign-in or token exchange that issues a key); the subject is the verified principal's id (principal_of_identity: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB), the group a configured self-serve grant, `through` a configured login module name or a constant"
            )
        )]
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_macros,
                reason = "x2 (2A A5/A3): one audit row per self-serve key minted (once per sign-in or token exchange that issues a key); the subject is the verified principal's id (principal_of_identity: at most the held identity block, host per-call out cap: plugin-loader instance.rs Ceilings::DEFAULT.max_out 1 MiB), the group a configured self-serve grant, `through` a configured login module name or a constant"
            )
        )]
        message: format!("self-serve key {verb} through {through} (group {group})"),
        ..Default::default()
    }
}

pub async fn issue_self_key(
    app: &App,
    handle: &Arc<AppHandle>,
    module: &str,
    principal: Principal,
    refresh: bool,
) -> SelfKeyIssue {
    let SelfMint {
        principal,
        team,
        granted_scopes,
        ttl,
    } = match admit_identified_self_mint(
        module,
        &principal,
        app.role_bindings(),
        &app.mint_policy,
        app.self_key_ttl_secs,
    ) {
        Ok(v) => v,
        Err(ExchangeError::OverCeiling(_)) => return SelfKeyIssue::OverCeiling,
        Err(_) => return SelfKeyIssue::NoGrant,
    };
    let Some(gov) = app.governance.clone() else {
        return SelfKeyIssue::NoGovernance;
    };

    let provisioner = Arc::new(HandleProvisioner::new(handle.clone(), principal.id.clone()));
    let keys = DeterministicEd25519Keys::new(gov, module, team, granted_scopes, provisioner);
    match issue_key(&keys, principal, ttl, refresh).await {
        Ok(k) => SelfKeyIssue::Issued {
            subject: principal.id.clone(),
            group: k.group,
            secret: k.secret,
        },
        Err(ExchangeError::Unbound) => SelfKeyIssue::Unbound,
        Err(ExchangeError::Held(reason)) => SelfKeyIssue::Held(reason),
        Err(_) => SelfKeyIssue::Failed,
    }
}

pub mod seam {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::extract::State;
    use axum::http::Request;
    use axum::response::Response;

    use crate::state::AppHandle;

    pub type Answer<T> = Pin<Box<dyn Future<Output = T> + Send>>;

    pub type FormAnswer = Result<Response, Box<Request<Body>>>;

    pub type CredentialFormFn = fn(Arc<AppHandle>, Request<Body>) -> Answer<FormAnswer>;

    /// `GET /auth/token` of a generation with no bound method: the request and the no-login page
    /// rendered once for the generation ([`LoginSeam::no_login_page`]).
    pub type NoLoginFn = fn(Arc<AppHandle>, Request<Body>, Arc<str>) -> Answer<Response>;

    /// The flow's handlers.
    #[derive(Clone, Copy)]
    pub struct LoginSeam {
        /// `GET /auth/token` of a generation with a bound method: the hosted browser login page.
        pub browser: fn(Arc<AppHandle>, Request<Body>) -> Answer<Response>,
        /// `GET /auth/token` of a generation with no bound method (assembled so when its router is
        /// built, `LoginRoutes`): the no-login page it was given, or the sign-out, begin
        /// and callback answers of a generation that has nothing to sign in through.
        pub no_login: NoLoginFn,
        /// The no-login page for a generation whose top-level `public_url` is this, rendered once
        /// when the generation's router is assembled.
        pub no_login_page: fn(Option<&str>) -> String,
        /// A `POST /auth/token` the flow owns (a credential-form submission): its answer, or the
        /// request handed back untouched when it is not the flow's (the headless exchange then
        /// judges it).
        pub credential_form: CredentialFormFn,
    }

    /// The one hosted-login flow this build links, installed once by the composition root. It is
    /// generic login custody: no authorization-server module owns it.
    static HOSTED_LOGIN: std::sync::OnceLock<LoginSeam> = std::sync::OnceLock::new();

    pub fn install(seam: LoginSeam) {
        let _ = HOSTED_LOGIN.set(seam);
    }

    fn hosted_login() -> Option<&'static LoginSeam> {
        HOSTED_LOGIN.get()
    }

    pub(crate) async fn browser(
        State(handle): State<Arc<AppHandle>>,
        req: Request<Body>,
    ) -> Response {
        match hosted_login() {
            Some(seam) => (seam.browser)(handle, req).await,
            None => super::unregistered_browser_response(),
        }
    }

    /// `GET /auth/token` of a generation assembled with no bound method: `page`, rendered when its
    /// router was built ([`no_login_page`]).
    pub(crate) async fn no_login(
        handle: Arc<AppHandle>,
        req: Request<Body>,
        page: Arc<str>,
    ) -> Response {
        match hosted_login() {
            Some(seam) => (seam.no_login)(handle, req, page).await,
            None => super::unregistered_browser_response(),
        }
    }

    /// The no-login page of a generation whose top-level `public_url` is `public_url`, rendered
    /// once when its router is assembled (empty when this build links no hosted-login flow: its
    /// [`no_login`] then answers 404).
    pub(crate) fn no_login_page(public_url: Option<&str>) -> Arc<str> {
        match hosted_login() {
            Some(seam) => Arc::from((seam.no_login_page)(public_url)),
            None => Arc::from(""),
        }
    }

    pub(crate) async fn credential_form(handle: Arc<AppHandle>, req: Request<Body>) -> FormAnswer {
        match hosted_login() {
            Some(seam) => (seam.credential_form)(handle, req).await,
            None => Err(Box::new(req)),
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/login_tests.rs"]
mod login_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/login_fault_tests.rs"]
mod login_fault_tests;
