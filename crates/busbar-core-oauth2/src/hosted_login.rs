// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::page::Page;
use base64::Engine as _;

use busbar_contract::auth::{BeginLogin, LoginForm, LoginKind, LoginOutcome, Principal};
use busbar_contract::json;
use busbar_kernel::audit::auditlog::AuditRowInput;
use busbar_kernel::auth::login::seam::{Answer, FormAnswer, LoginSeam};
use busbar_kernel::auth::login::{
    begin_redirect, complete_redirect, issue_self_key, login_method, login_methods, login_step,
    remember_login_form, LoginJudged, LoginStep, RedirectStart, SelfKeyIssue,
};
use busbar_kernel::auth::login_limits::key::StateKey;
use busbar_kernel::auth::login_limits::source::SourceBucket;
use busbar_kernel::auth::login_limits::{
    claim_login_state, credential_attempt, ClientSource, CredentialAttempt, CredentialVerdict,
    DoorFuture, LoginGuard, SourceAdmission, StateClaim,
};
use busbar_kernel::diagnostics::{
    diag_warn, LOGIN_AUTHORIZE_URL_REFUSED, LOGIN_PLUGIN_NOT_RUN, LOGIN_STATE_TOO_LARGE,
    LOGIN_STATE_UNSEALED,
};
use busbar_kernel::state::{App, AppHandle};

use crate::pkce;

/// The login-state cookie. `__Host-`: Secure, `Path=/`, no `Domain`, so a sibling subdomain cannot
/// plant ("toss") one; its value is MACed and single-use (see [`LoginCookie`]).
const LOGIN_COOKIE: &str = "__Host-busbar_login";

const FORM_STATE_FIELD: &str = "__state";

const LOGIN_COOKIE_MAX_AGE: u32 = 600;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// `GET /auth/token` of a generation with a bound method: sign-out, a callback, a begin, or the
/// chooser of its bound methods.
async fn browser(handle: Arc<AppHandle>, req: Request<Body>) -> Response {
    hosted(handle, req, chooser).await
}

/// `GET /auth/token` of a generation with no bound method, as its router was assembled: the same
/// sign-out, callback and begin answers (a callback is still refused and audited, a begin is 404),
/// and the no-login `page` rendered once for the generation in place of a chooser.
async fn no_login(handle: Arc<AppHandle>, req: Request<Body>, page: Arc<str>) -> Response {
    hosted(handle, req, move |_: &App| {
        html_no_store(String::from(&*page))
    })
    .await
}

/// One `GET /auth/token`: `landing` answers a request that is neither a sign-out, a callback nor a
/// begin.
async fn hosted(
    handle: Arc<AppHandle>,
    req: Request<Body>,
    landing: impl FnOnce(&App) -> Response,
) -> Response {
    let app = handle.load();

    // The callback query as the browser sent it: a redirect login's plugin reads its own answer
    // (code, state, issuer, ...) from it.
    let raw_query = req.uri().query().unwrap_or("").to_owned();
    let params = parse_query(&raw_query);
    let cookie_raw = read_cookie(&req);

    let sec_fetch_site = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    // Who begins or completes a sign-in (the redirect BEGIN and CALLBACK are limited per source,
    // and their audit rows are gated per source): the socket peer the listener recorded, under
    // `client_address`. Resolved only for a begin or a callback.
    let source = (get("code").is_some() || get("method").is_some()).then(|| {
        app.login_guard()
            .source_of(crate::issuer::peer_of(&req), req.headers())
    });
    drop(req);

    if get("logout").is_some() {
        return signed_out();
    }

    if get("code").is_some() {
        return callback(&app, &handle, cookie_raw, &raw_query, get("state"), source).await;
    }
    match get("method") {
        Some(method) => {
            let refresh = refresh_rotates(
                get("refresh").as_deref() == Some("1"),
                sec_fetch_site.as_deref(),
            );
            begin(&app, &method, refresh, source).await
        }
        None => landing(&app),
    }
}

pub(crate) const REFRESH_NEEDS_SAME_ORIGIN: bool = true;

fn refresh_rotates(refresh_param: bool, sec_fetch_site: Option<&str>) -> bool {
    refresh_rotates_under(REFRESH_NEEDS_SAME_ORIGIN, refresh_param, sec_fetch_site)
}

fn refresh_rotates_under(
    needs_same_origin: bool,
    refresh_param: bool,
    sec_fetch_site: Option<&str>,
) -> bool {
    refresh_param && (!needs_same_origin || sec_fetch_site == Some("same-origin"))
}

fn chooser(app: &App) -> Response {
    let methods: Vec<_> = login_methods(app).filter(|m| m.has_button).collect();
    // Mounted only for a generation with a bound method (`LoginRoutes`, assembled after the bind):
    // every bound method carries the public URL its bind checked, the generation's one.
    let base_url: Option<Arc<str>> = methods.first().map(|method| Arc::clone(&method.public_url));
    let buttons: Vec<(String, (String, String))> = methods
        .into_iter()
        .map(|m| {
            let brand = button_presentation(&m.name, m.presentation.as_ref());
            (m.name, brand)
        })
        .collect();
    html_no_store(render_chooser(&buttons, base_url.as_deref()))
}

async fn begin(
    app: &App,
    method: &str,
    refresh: bool,
    source: Option<busbar_kernel::auth::login_limits::ClientSource>,
) -> Response {
    let Some(view) = login_method(app, method).filter(|m| m.has_button) else {
        // A configured login the bind left unserved answers the code it warned (2B-features
        // 19:02 J3), so the user's page and the operator's log name the same published fix.
        if busbar_kernel::auth::login::login_unserved(app, method) {
            return unserved_login();
        }
        return error_page(
            StatusCode::NOT_FOUND,
            "Sign-in method not found",
            "That sign-in method isn't available here. Head back and choose one of the listed options.",
        );
    };
    // The begin's one clock read: its limiter, and the login cookie's issue time.
    let now = busbar_kernel::store::now();
    // Design-review condition (5): a redirect BEGIN calls the plugin under one of the node's few
    // offload permits, so each source begins at most `per_source.max_submissions_per_minute` a
    // minute; the next is throttled before any plugin call. A credential begin takes its own node
    // ceiling and the per-source budget. Either is judged before the begin draws any OS
    // randomness (2B-features 19:47 P1), so a refused begin draws none.
    let throttled = match view.login_kind {
        LoginKind::Redirect => {
            source.and_then(|source| app.login_guard().begin_throttled(method, source, now))
        }
        LoginKind::Credential => credential_throttled(&AppDoor::serving(app, source), method, now),
    };
    if let Some(retry_after_secs) = throttled {
        return too_many_attempts(retry_after_secs);
    }
    let redirect_uri = token_redirect_uri(&view.public_url);
    // A native door mints its own PKCE and keeps it in its STATE: core mints the state and the
    // nonce only.
    let (Some(state), Some(nonce)) = (
        pkce::random_b64url(pkce::STATE_BYTES),
        pkce::random_b64url(pkce::STATE_BYTES),
    ) else {
        tracing::warn!("OS randomness unavailable for hosted sign-in");
        record_gated(
            app,
            source,
            &LoginAudit::Failed {
                method: method.to_owned(),
                reason: FailReason::Outage,
            },
        );
        return error_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-in unavailable",
            "This sign-in method couldn't be started right now. Please try again in a moment.",
        );
    };

    let begun = match view.login_kind {
        LoginKind::Redirect => {
            // The kernel admitted the URL's origin; a URL core still may not send a browser to
            // (`allowed_location`) is refused, and audited, by `begin_answer`.
            match begin_redirect(app, method, &redirect_uri, &state, &nonce).await {
                Ok(start) => Begun::Redirect(start),
                Err(outcome) => refused_begin(outcome),
            }
        }
        LoginKind::Credential => {
            let begin = BeginLogin {
                redirect_uri,
                state: state.clone(),
                code_challenge: String::new(),
                nonce: None,
                scopes: Vec::new(),
            };
            credential_step(&AppDoor::serving(app, source), method, begin).await
        }
    };
    let seal = CookieSeal::at(app, now);
    begin_answer(
        &seal,
        method,
        view.presentation.as_ref(),
        &view.public_url,
        state,
        nonce,
        refresh,
        begun,
        &|row| record_gated(app, source, row),
    )
}

/// A credential login's BEGIN through `door`, in the order [`begin`] takes it: first
/// [`credential_throttled`] (`Err(retry_after_secs)`, answered 429 with no cookie), then
/// [`credential_step`].
#[cfg(test)]
async fn credential_begun(
    door: &AppDoor<'_>,
    method: &str,
    begin: BeginLogin,
    now: u64,
) -> Result<Begun, u64> {
    match credential_throttled(door, method, now) {
        Some(retry_after_secs) => Err(retry_after_secs),
        None => Ok(credential_step(door, method, begin).await),
    }
}

/// A credential login's BEGIN limit through `door`: `Some(retry_after_secs)` when the node's
/// credential begin ceiling and then the sender's per-source budget (2B-features 16:16: as the
/// redirect begins and callbacks take theirs) refuse it; else `None`, and it is counted. Judged
/// before the begin draws its state and nonce.
fn credential_throttled(door: &AppDoor<'_>, method: &str, now: u64) -> Option<u64> {
    door.guard()
        .credential_begin_throttled(method, door.source(), now)
}

/// A credential login's begin step through `door`, once [`credential_throttled`] admitted it: the
/// plugin's form, kept as the one the method declares, or no start at all.
async fn credential_step(door: &AppDoor<'_>, method: &str, begin: BeginLogin) -> Begun {
    match door.begin(method, begin).await {
        LoginOutcome::Prompt(form) => {
            door.remember(method, &form);
            Begun::Prompt(form)
        }
        outcome => refused_begin(outcome),
    }
}

/// The only address a hosted login hands an identity provider to send the browser back to:
/// `<public_url>/auth/token` under the public URL the bind checked, never one a request names.
fn token_redirect_uri(public_url: &str) -> String {
    format!("{public_url}/auth/token")
}

/// How a method's sign-in began: the identity provider's authorization URL with the plugin's
/// STATE as the kernel sealed it, core's credential form, or no start at all: an outage (with the
/// retry the plugin stated) or a refusal (and why, as its audit row states it). A begin a node
/// ceiling or the per-source budget refused is answered 429 before any of these (audited by the
/// limiter).
enum Begun {
    Redirect(RedirectStart),
    Prompt(LoginForm),
    Outage { retry_after_secs: Option<u64> },
    Refused(FailReason),
}

/// The largest `Set-Cookie` value the login cookie may take: what every browser keeps for one
/// cookie. A larger one (a plugin STATE too big to carry) is refused, never truncated.
const LOGIN_COOKIE_MAX_BYTES: usize = 4096;

/// [`begin_answer`] with no audit row written.
#[cfg(test)]
fn begin_outcome(
    seal: &CookieSeal,
    method: &str,
    presentation: Option<&busbar_contract::auth_calls::LoginPresentation>,
    base_url: &str,
    state: String,
    nonce: String,
    refresh: bool,
    begun: Begun,
) -> Response {
    begin_answer(
        seal,
        method,
        presentation,
        base_url,
        state,
        nonce,
        refresh,
        begun,
        &|_| {},
    )
}

/// The answer of a BEGIN: the 302 to the identity provider or the credential form, each setting
/// the login cookie, or a refusal with no cookie. `audit` writes the audit row of a refusal.
fn begin_answer(
    seal: &CookieSeal,
    method: &str,
    presentation: Option<&busbar_contract::auth_calls::LoginPresentation>,
    base_url: &str,
    state: String,
    nonce: String,
    refresh: bool,
    begun: Begun,
    audit: &dyn Fn(&LoginAudit),
) -> Response {
    let refused = |reason: FailReason| {
        audit(&LoginAudit::Failed {
            method: method.to_owned(),
            reason,
        });
        begin_unavailable()
    };
    match begun {
        Begun::Redirect(RedirectStart { url, sealed_state }) => {
            let Some(location) = allowed_location(&url) else {
                diag_warn!(
                    LOGIN_AUTHORIZE_URL_REFUSED,
                    method = %method,
                    cause = "authorization URL refused",
                    "sign-in refused (502): the login plugin answered an authorization URL that is \
                     not an absolute https URL (http only on a loopback host) without user info"
                );
                return refused(FailReason::SecurityCheck);
            };
            if sealed_state.is_empty() {
                diag_warn!(
                    LOGIN_STATE_UNSEALED,
                    method = %method,
                    cause = "no plugin state",
                    "sign-in refused (502): the login plugin's state was not sealed"
                );
                return refused(FailReason::SecurityCheck);
            }
            let cookie = LoginCookie {
                method: method.to_string(),
                code_verifier: String::new(),
                state,
                nonce,
                plugin_state: sealed_state,
                refresh,
                iat: seal.now,
            }
            .encode(seal);
            let set = set_cookie(&cookie);
            if set.len() > LOGIN_COOKIE_MAX_BYTES {
                diag_warn!(
                    LOGIN_STATE_TOO_LARGE,
                    method = %method,
                    cause = "plugin state too large",
                    bytes = set.len(),
                    max = LOGIN_COOKIE_MAX_BYTES,
                    "sign-in refused (502): the login plugin's state does not fit the login cookie"
                );
                return refused(FailReason::SecurityCheck);
            }
            let Ok(set) = header::HeaderValue::try_from(set) else {
                return refused(FailReason::SecurityCheck);
            };
            let mut resp = Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, location)
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::REFERRER_POLICY, "no-referrer")
                .body(Body::empty())
                .expect("302 with a pre-validated Location");
            resp.headers_mut().append(header::SET_COOKIE, set);
            resp
        }

        Begun::Prompt(form) => {
            let cookie = LoginCookie {
                method: method.to_string(),
                code_verifier: String::new(),
                state: state.clone(),
                nonce: String::new(),
                plugin_state: String::new(),
                refresh,
                iat: seal.now,
            }
            .encode(seal);
            let page = render_login_form(method, presentation, &form, &state, base_url, refresh);
            let mut resp = html_no_store(page);
            resp.headers_mut().append(
                header::SET_COOKIE,
                set_cookie(&cookie).parse().expect("cookie"),
            );
            resp
        }

        // As the callback answers an outage: retryable, with the stated (clamped) Retry-After.
        Begun::Outage { retry_after_secs } => {
            audit(&LoginAudit::Failed {
                method: method.to_owned(),
                reason: FailReason::Outage,
            });
            provider_unavailable(method, retry_after_secs)
        }

        Begun::Refused(reason) => refused(reason),
    }
}

fn begin_unavailable() -> Response {
    error_page(
        StatusCode::BAD_GATEWAY,
        "Sign-in unavailable",
        "This sign-in method couldn't be started right now. Please try again in a moment.",
    )
}

/// `url` as a `Location` core may send a browser to: an absolute `https` URL, or `http` only on
/// a loopback host (a loopback IP or `localhost`: hosted login's one loopback rule), with no user
/// info, spelled in printable ASCII only (so no header can be split and no parser reads it
/// differently from the browser). Anything else a login plugin answers is refused.
fn allowed_location(url: &str) -> Option<header::HeaderValue> {
    let prefixed = |prefix: &str| {
        url.get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    };
    let https = prefixed("https://");
    if !(https || prefixed("http://")) {
        return None;
    }
    if url.contains('\\') || !url.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    // The one origin function the kernel pinned the login's origins with and read the plugin's URL
    // through (2B-features 19:02 J2): `https`, or `http` on the one loopback rule's hosts, with no
    // user info.
    busbar_kernel::auth::login::redirect_origin(url)?;
    header::HeaderValue::try_from(url).ok()
}

async fn callback(
    app: &App,
    handle: &Arc<AppHandle>,
    cookie_raw: Option<String>,
    callback_query: &str,
    state: Option<String>,
    source: Option<ClientSource>,
) -> Response {
    let seal = CookieSeal::of(app);
    let SignedIn {
        cookie,
        principal,
        public_url,
    } = match redirect_callback(
        &AppDoor::serving(app, source),
        &seal,
        cookie_raw,
        callback_query,
        state.as_deref(),
    )
    .await
    {
        Ok(signed_in) => signed_in,
        Err(response) => return *response,
    };
    issue_and_render(
        app,
        handle,
        &public_url,
        &cookie.method,
        principal,
        cookie.refresh,
    )
    .await
}

/// A redirect sign-in its callback completed: the spent cookie, the verified principal, and the
/// public URL its method's bind checked (the redirect address's base and the key page's
/// `base_url`).
struct SignedIn {
    cookie: LoginCookie,
    principal: Principal,
    public_url: Arc<str>,
}

/// What a redirect callback, and a credential login's begin and form submission, ask of the
/// generation they run under, and who sent the request: one concrete door (§3.1), its order of
/// checks the flow functions' own.
struct AppDoor<'g> {
    generation: Generation<'g>,
    source: Option<ClientSource>,
}

/// The generation a door reaches. In service it is always the serving one. Under test a scripted
/// generation (`hosted_login_tests::Scripted`) answers what reaches past core (the bound method,
/// the claim store, the plugin's COMPLETE, begin and attempt, the audit log) and carries the
/// login guard and the clock as values; the door's throttle and its audit gate are this type's.
#[derive(Clone, Copy)]
enum Generation<'g> {
    Serving(&'g App),
    #[cfg(test)]
    Scripted(&'g hosted_login_tests::Scripted),
}

impl<'g> AppDoor<'g> {
    /// The serving generation `app`, and who sent the request.
    fn serving(app: &'g App, source: Option<ClientSource>) -> Self {
        Self {
            generation: Generation::Serving(app),
            source,
        }
    }

    /// The public URL its bind checked, while `method` is still a configured method with a
    /// button; `None` once it is not.
    fn bound(&self, method: &str) -> Option<Arc<str>> {
        match self.generation {
            Generation::Serving(app) => login_method(app, method)
                .filter(|m| m.has_button)
                .map(|m| m.public_url),
            #[cfg(test)]
            Generation::Scripted(script) => script.bound(),
        }
    }

    /// `method`'s login kind and the public URL its bind checked, while it is still a configured
    /// method with a button; `None` once it is not.
    fn kind_of(&self, method: &str) -> Option<(LoginKind, Arc<str>)> {
        match self.generation {
            Generation::Serving(app) => login_method(app, method)
                .filter(|m| m.has_button)
                .map(|m| (m.login_kind, m.public_url)),
            #[cfg(test)]
            Generation::Scripted(script) => script.kind_of(),
        }
    }

    /// Spend the login's state (a core store call): a cookie completes at most once, fleet-wide.
    fn claim<'a>(&'a self, cookie: &'a LoginCookie) -> DoorFuture<'a, StateClaim> {
        match self.generation {
            Generation::Serving(app) => {
                let expires_at = cookie.iat.saturating_add(u64::from(LOGIN_COOKIE_MAX_AGE));
                Box::pin(claim_login_state(
                    app,
                    &cookie.state,
                    cookie.iat,
                    expires_at,
                ))
            }
            #[cfg(test)]
            Generation::Scripted(script) => {
                let claim = script.claim();
                Box::pin(async move { claim })
            }
        }
    }

    /// COMPLETE of the cookie's method through its native door: the raw callback query, the
    /// cookie's sealed plugin STATE, state and nonce, and the redirect URI.
    fn complete<'a>(
        &'a self,
        cookie: &'a LoginCookie,
        callback_query: &'a str,
        redirect_uri: &'a str,
    ) -> DoorFuture<'a, LoginJudged> {
        match self.generation {
            Generation::Serving(app) => Box::pin(async move {
                let (judged, _) = complete_redirect(
                    app,
                    &cookie.method,
                    callback_query,
                    &cookie.plugin_state,
                    &cookie.state,
                    &cookie.nonce,
                    redirect_uri,
                )
                .await;
                judged
            }),
            #[cfg(test)]
            Generation::Scripted(script) => {
                let judged = script.complete(cookie, callback_query, redirect_uri);
                Box::pin(async move { judged })
            }
        }
    }

    /// `Some(retry_after_secs)` when the sender has spent its per-source budget: a callback is
    /// refused before the claim (a store call) and any plugin call. An unattributed sender is
    /// never throttled here.
    fn throttled(&self, method: &str) -> Option<u64> {
        let source = self.source?;
        self.guard().callback_throttled(method, source, self.now())
    }

    /// The node's login limiter state: its ceilings and its audit gate.
    fn guard(&self) -> &LoginGuard {
        match self.generation {
            Generation::Serving(app) => app.login_guard(),
            #[cfg(test)]
            Generation::Scripted(script) => script.guard(),
        }
    }

    /// Who sent the request, as the listener recorded it.
    fn source(&self) -> Option<ClientSource> {
        self.source
    }

    /// Now, Unix seconds.
    fn now(&self) -> u64 {
        match self.generation {
            Generation::Serving(_) => busbar_kernel::store::now(),
            #[cfg(test)]
            Generation::Scripted(script) => script.now(),
        }
    }

    /// BEGIN of `method`: the step its form comes from (the kernel's `login_step`).
    fn begin<'a>(&'a self, method: &'a str, begin: BeginLogin) -> DoorFuture<'a, LoginOutcome> {
        match self.generation {
            Generation::Serving(app) => Box::pin(login_step(app, method, LoginStep::Begin(begin))),
            #[cfg(test)]
            Generation::Scripted(script) => {
                let outcome = script.begin();
                Box::pin(async move { outcome })
            }
        }
    }

    /// Keep `form` as the one `method` declares.
    fn remember(&self, method: &str, form: &LoginForm) {
        match self.generation {
            Generation::Serving(app) => remember_login_form(app, method, form),
            #[cfg(test)]
            Generation::Scripted(_) => {}
        }
    }

    /// Judge and run one submission whose per-source step `admitted` was taken before its claim:
    /// the limiter's per-account step, then the plugin, at `now` (the submission's clock read).
    fn attempt(
        &self,
        attempt: CredentialAttempt,
        admitted: SourceAdmission,
        now: u64,
    ) -> DoorFuture<'_, CredentialVerdict> {
        match self.generation {
            Generation::Serving(app) => Box::pin(credential_attempt(app, attempt, admitted, now)),
            #[cfg(test)]
            Generation::Scripted(script) => {
                let verdict = script.attempt();
                Box::pin(async move { verdict })
            }
        }
    }

    /// Write one audit row the login audit gate admitted.
    fn record(&self, row: &LoginAudit) {
        match self.generation {
            Generation::Serving(_) => record_audit(row),
            #[cfg(test)]
            Generation::Scripted(script) => script.record(row),
        }
    }

    /// Write one audit row, through the login audit gate.
    fn audit(&self, row: &LoginAudit) {
        if gate_admits(self.guard(), self.source(), row, self.now()) {
            self.record(row);
        }
    }
}

/// A redirect login's callback, up to the verified principal. In this order: the cookie (MAC
/// and age), the sender's per-source budget, the constant-time state check, the method still
/// bound, the single-use claim, a sealed plugin STATE present; only then is the door's COMPLETE
/// called. Every refusal clears the cookie, an absent or undecodable one and the spent budget
/// included, so the browser never keeps a cookie that cannot complete; each one from the state
/// check on writes one audit row, through the login audit gate (so a replayed cookie writes a
/// bounded number of rows, its repeats counted in the gate's summary).
async fn redirect_callback(
    door: &AppDoor<'_>,
    seal: &CookieSeal,
    cookie_raw: Option<String>,
    callback_query: &str,
    state: Option<&str>,
) -> Result<SignedIn, Box<Response>> {
    let Some(cookie) = cookie_raw.and_then(|raw| LoginCookie::decode(&raw, seal)) else {
        return Err(Box::new(clear_and(session_expired())));
    };
    // Every callback with a valid cookie spends the sender's per-source budget, a replayed or
    // mismatched one included: a cookie replayed for its whole life reaches the claim store at
    // most that many times a minute.
    if let Some(retry_after_secs) = door.throttled(&cookie.method) {
        return Err(Box::new(clear_and(too_many_attempts(retry_after_secs))));
    }
    let failed = |reason: FailReason| {
        door.audit(&LoginAudit::Failed {
            method: cookie.method.clone(),
            reason,
        });
    };

    let state_ok =
        state.is_some_and(|s| busbar_contract::redacted::constant_time_eq(s, &cookie.state));
    if !state_ok {
        failed(FailReason::State);
        return Err(Box::new(clear_and(security_check_failed())));
    }

    let Some(public_url) = door.bound(&cookie.method) else {
        failed(FailReason::Unbound);
        return Err(Box::new(clear_and(error_page(
            StatusCode::BAD_REQUEST,
            "Sign-in method not found",
            "That sign-in method is no longer available. Head back and choose one of the listed \
             options.",
        ))));
    };
    match door.claim(&cookie).await {
        StateClaim::Fresh => {}
        StateClaim::Replayed => {
            failed(FailReason::Replayed);
            return Err(Box::new(clear_and(session_expired())));
        }
        StateClaim::Unavailable => {
            failed(FailReason::Outage);
            return Err(Box::new(clear_and(provider_unreachable(None))));
        }
    }
    if cookie.plugin_state.is_empty() {
        failed(FailReason::SecurityCheck);
        return Err(Box::new(clear_and(security_check_failed())));
    }

    let redirect_uri = token_redirect_uri(&public_url);
    let outcome = match door.complete(&cookie, callback_query, &redirect_uri).await {
        LoginJudged::Plugin(outcome) => outcome,
        // A plugin that broke its contract is a declined sign-in, as a credential one is.
        LoginJudged::Faulted => LoginOutcome::Reject,
        LoginJudged::NotRun => {
            diag_warn!(
                LOGIN_PLUGIN_NOT_RUN,
                method = %cookie.method,
                cause = "login plugin not run",
                "sign-in refused (503, retryable): the login plugin could not be started"
            );
            failed(FailReason::Outage);
            return Err(Box::new(clear_and(provider_unreachable(None))));
        }
    };
    door.audit(&match &outcome {
        LoginOutcome::Identify(principal) => LoginAudit::Succeeded {
            method: cookie.method.clone(),
            subject: principal.id.clone(),
        },
        LoginOutcome::SecurityCheckFailed => LoginAudit::Failed {
            method: cookie.method.clone(),
            reason: FailReason::SecurityCheck,
        },
        LoginOutcome::Outage { .. } => LoginAudit::Failed {
            method: cookie.method.clone(),
            reason: FailReason::Outage,
        },
        LoginOutcome::Reject
        | LoginOutcome::Authorize(_)
        | LoginOutcome::Prompt(_)
        | LoginOutcome::Exchange(_) => LoginAudit::Failed {
            method: cookie.method.clone(),
            reason: FailReason::Declined,
        },
    });
    let principal = callback_outcome(&cookie.method, outcome)?;
    Ok(SignedIn {
        cookie,
        principal,
        public_url,
    })
}

/// One audit row of a redirect sign-in: who signed in through which method, or that a sign-in
/// failed and why. Never the code, the state, the nonce, the plugin's STATE or a token.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LoginAudit {
    /// `auth.login_succeeded`, under the verified subject.
    Succeeded { method: String, subject: String },
    /// `auth.login_failed`, under `anonymous`.
    Failed { method: String, reason: FailReason },
}

/// Why a redirect sign-in failed, as its audit row states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailReason {
    /// The callback's state was not the cookie's.
    State,
    /// The cookie was already used.
    Replayed,
    /// The plugin STATE was missing or did not open, or the plugin's own check failed.
    SecurityCheck,
    /// The identity provider or the plugin declined.
    Declined,
    /// The identity provider, the plugin or the core store could not answer.
    Outage,
    /// The cookie's method is no longer bound in the serving generation (a reload removed or
    /// replaced it).
    Unbound,
}

impl FailReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Replayed => "replayed",
            Self::SecurityCheck => "security_check",
            Self::Declined => "declined",
            Self::Outage => "outage",
            Self::Unbound => "unbound",
        }
    }
}

/// How a BEGIN that started no sign-in ended: an outage (the plugin, its identity provider or
/// core could not answer, a step that never ran or faulted included), with the retry it stated; a
/// failed security check (an authorization URL on an undeclared origin); or a refusal.
fn refused_begin(outcome: LoginOutcome) -> Begun {
    match outcome {
        LoginOutcome::Outage { retry_after_secs } => Begun::Outage { retry_after_secs },
        LoginOutcome::SecurityCheckFailed => Begun::Refused(FailReason::SecurityCheck),
        _ => Begun::Refused(FailReason::Declined),
    }
}

/// Write `row` to the admin audit log when the login audit gate admits it.
fn record_gated(app: &App, source: Option<ClientSource>, row: &LoginAudit) {
    if gate_admits(app.login_guard(), source, row, busbar_kernel::store::now()) {
        record_audit(row);
    }
}

/// THE LOGIN AUDIT GATE, for a hosted-login row: the first row of its action about one subject
/// in a minute is written (a failure row within the node's login audit budget for rejections; a
/// success row is never budgeted); every other is counted, and the count is written as one
/// `auth.login_throttled.suppressed` summary row once the minute has passed. The subject of a failure
/// is the method, the reason and the sender's source; of a success, the method and the signed-in
/// subject.
fn gate_admits(
    guard: &LoginGuard,
    source: Option<ClientSource>,
    row: &LoginAudit,
    now: u64,
) -> bool {
    let (action, subject) = match row {
        LoginAudit::Succeeded { method, subject } => {
            ("auth.login_succeeded", format!("login:{method}:{subject}"))
        }
        LoginAudit::Failed { method, reason } => (
            "auth.login_failed",
            format!("login:{method}:{}:{}", reason.as_str(), source_key(source)),
        ),
    };
    guard.admit_audit(action, &subject, now)
}

/// How a sender is named in an audit gate subject: its per-source bucket, or `unattributed`.
fn source_key(source: Option<ClientSource>) -> String {
    match source {
        Some(ClientSource::Known(ip)) => SourceBucket::base(ip).label(),
        _ => SourceBucket::Shared.label(),
    }
}

/// Write `row` to the admin audit log.
fn record_audit(row: &LoginAudit) {
    busbar_kernel::audit_ring::AUDIT.record_row(audit_row(row));
}

/// The admin audit row `row` is written as: resource `login:<method>`.
fn audit_row(row: &LoginAudit) -> AuditRowInput {
    match row {
        LoginAudit::Succeeded { method, subject } => AuditRowInput {
            action: "auth.login_succeeded".into(),
            resource: format!("login:{method}"),
            outcome: busbar_kernel::audit_ring::OUTCOME_APPLIED.into(),
            principal: subject.clone(),
            ..AuditRowInput::default()
        },
        LoginAudit::Failed { method, reason } => AuditRowInput {
            action: "auth.login_failed".into(),
            resource: format!("login:{method}"),
            outcome: busbar_kernel::audit_ring::OUTCOME_REJECTED.into(),
            principal: "anonymous".into(),
            message: format!("sign-in failed: {}", reason.as_str()),
            ..AuditRowInput::default()
        },
    }
}

fn callback_outcome(method: &str, outcome: LoginOutcome) -> Result<Principal, Box<Response>> {
    match outcome {
        LoginOutcome::Identify(principal) => Ok(principal),
        LoginOutcome::Outage { retry_after_secs } => {
            Err(clear_and(provider_unavailable(method, retry_after_secs)))
        }
        LoginOutcome::SecurityCheckFailed => Err(clear_and(security_check_failed())),
        LoginOutcome::Reject => Err(clear_and(error_page(
            StatusCode::UNAUTHORIZED,
            "Sign-in was declined",
            "Your identity provider declined this sign-in. Check with your Busbar admin if \
             this keeps happening.",
        ))),
        LoginOutcome::Authorize(_) | LoginOutcome::Prompt(_) | LoginOutcome::Exchange(_) => {
            Err(clear_and(error_page(
                StatusCode::BAD_GATEWAY,
                "Sign-in unavailable",
                "Something went wrong completing this sign-in. Please head back and try again.",
            )))
        }
    }
    .map_err(Box::new)
}

async fn issue_and_render(
    app: &App,
    handle: &Arc<AppHandle>,
    base_url: &str,
    module_name: &str,
    principal: Principal,
    refresh: bool,
) -> Response {
    let issue = issue_self_key(app, handle, module_name, principal, refresh).await;
    if let Some(row) = key_issued_row(module_name, refresh, &issue) {
        busbar_kernel::audit_ring::AUDIT.record_row(row);
    }
    key_answer(base_url, module_name, issue)
}

/// The answer of a completed sign-in (redirect or credential), key or refusal: its page, and the
/// login cookie cleared, since its state is spent.
fn key_answer(base_url: &str, module_name: &str, issue: SelfKeyIssue) -> Response {
    clear_and(issue_page(base_url, module_name, issue))
}

/// The audit row of a key a hosted sign-in issued or rotated: `self_serve.mint` / applied on
/// `subject:<subject>`, under the subject. Never the key. None for a refusal: the kernel's
/// self-serve mint audits those.
fn key_issued_row(method: &str, refresh: bool, issue: &SelfKeyIssue) -> Option<AuditRowInput> {
    let SelfKeyIssue::Issued { subject, group, .. } = issue else {
        return None;
    };
    Some(busbar_kernel::auth::login::self_key_minted_row(
        subject,
        group,
        refresh,
        &format!("login:{method}"),
    ))
}

fn issue_page(base_url: &str, module_name: &str, issue: SelfKeyIssue) -> Response {
    match issue {
        SelfKeyIssue::Issued {
            subject,
            group,
            secret,
        } => {
            let page = render_key_issued(
                &subject,
                &group,
                secret.expose(&busbar_kernel::seal::lend()),
                base_url,
                module_name,
            );
            html_no_store(page)
        }

        SelfKeyIssue::OverCeiling => error_page(
            StatusCode::FORBIDDEN,
            "Key not permitted",
            "Your Busbar policy does not allow the key your account would be issued. Ask your \
             Busbar admin to review your access.",
        ),

        SelfKeyIssue::Held(reason) => error_page(
            StatusCode::FORBIDDEN,
            "Your key is on hold",
            reason.message(),
        ),
        SelfKeyIssue::NoGrant | SelfKeyIssue::Unbound => error_page(
            StatusCode::FORBIDDEN,
            "No access yet",
            "Your account isn't granted a self-serve key yet. Ask your Busbar admin to assign \
             you a role.",
        ),
        SelfKeyIssue::NoGovernance => error_page(
            StatusCode::BAD_GATEWAY,
            "Key issuing unavailable",
            "Busbar can't issue keys right now. Please contact your Busbar admin.",
        ),
        SelfKeyIssue::Failed => error_page(
            StatusCode::BAD_GATEWAY,
            "Couldn't issue your key",
            "We couldn't issue your key this time. Please head back and try again in a moment.",
        ),
    }
}

async fn credential_submit(
    app: &App,
    handle: &Arc<AppHandle>,
    cookie_raw: String,
    form: Vec<(String, String)>,
    source: busbar_kernel::auth::login_limits::ClientSource,
) -> Response {
    let seal = CookieSeal::of(app);
    let SignedIn {
        cookie,
        principal,
        public_url,
    } = match credential_signed_in(
        &AppDoor::serving(app, Some(source)),
        &seal,
        &cookie_raw,
        form,
        source,
    )
    .await
    {
        Ok(signed_in) => signed_in,
        Err(response) => return *response,
    };
    issue_and_render(
        app,
        handle,
        &public_url,
        &cookie.method,
        principal,
        cookie.refresh,
    )
    .await
}

/// A credential form submission through `door`, up to the verified principal. In this order, the
/// redirect callback's (2B-features 17:20 C1/C2, R5-FINDINGS 11): the cookie (MAC and age), the
/// node's credential submission ceiling and the sender's per-source step, the ceiling spent only
/// when the source is within its own budget ([`LoginGuard::credential_submit_admitted`]); then the
/// state and kind checks ([`credential_precheck`]), the single-use claim, and the limiter's
/// per-account step and the plugin ([`AppDoor::attempt`]). Every refusal clears the cookie. The
/// seal's `now` is the submission's one clock read.
async fn credential_signed_in(
    door: &AppDoor<'_>,
    seal: &CookieSeal,
    cookie_raw: &str,
    form: Vec<(String, String)>,
    source: ClientSource,
) -> Result<SignedIn, Box<Response>> {
    let now = seal.now;
    let submitted_state = form
        .iter()
        .find(|(k, _)| k == FORM_STATE_FIELD)
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let (cookie, public_url, admitted) = credential_precheck(
        seal,
        cookie_raw,
        submitted_state,
        |method| door.guard().credential_submit_admitted(method, source, now),
        |method| door.kind_of(method),
        &|row: &LoginAudit| door.audit(row),
    )?;
    claim_once(door, &cookie, &admitted).await?;

    let verdict = door
        .attempt(
            CredentialAttempt {
                method: cookie.method.clone(),
                state: cookie.state.clone(),
                form: form
                    .into_iter()
                    .filter(|(k, _)| k != FORM_STATE_FIELD)
                    .collect(),
                source,
            },
            admitted,
            now,
        )
        .await;
    let principal = verdict_response(&cookie.method, verdict)?;
    Ok(SignedIn {
        cookie,
        principal,
        public_url,
    })
}

/// The credential form's checks before its single-use claim: the cookie (MAC and age); then
/// `admit`, the node's ceiling and the sender's per-source step (`Err(retry_after_secs)`: 429,
/// audited by the limiter), before any cheaper check writes a row, as the redirect callback takes
/// its limiter; then the submitted state against the cookie's (constant time), the cookie's
/// method still bound with a button (`kind_of` answers its login kind and the public URL its bind
/// checked, which a passing submission is answered under), and that method a credential login.
/// Every refusal clears the cookie; each one past the limiter writes one audit row through `audit`
/// (the login audit gate in service). A cookie that does not decode names no method and writes
/// none, as on the redirect callback.
fn credential_precheck<T>(
    seal: &CookieSeal,
    cookie_raw: &str,
    submitted_state: &str,
    admit: impl FnOnce(&str) -> Result<T, u64>,
    kind_of: impl Fn(&str) -> Option<(LoginKind, Arc<str>)>,
    audit: &dyn Fn(&LoginAudit),
) -> Result<(LoginCookie, Arc<str>, T), Box<Response>> {
    let Some(cookie) = LoginCookie::decode(cookie_raw, seal) else {
        return Err(Box::new(clear_and(session_expired())));
    };
    let admitted = match admit(&cookie.method) {
        Ok(admitted) => admitted,
        Err(retry_after_secs) => {
            return Err(Box::new(clear_and(too_many_attempts(retry_after_secs))))
        }
    };
    let failed = |reason: FailReason| {
        audit(&LoginAudit::Failed {
            method: cookie.method.clone(),
            reason,
        });
    };
    if !busbar_contract::redacted::constant_time_eq(submitted_state, &cookie.state) {
        failed(FailReason::State);
        return Err(Box::new(clear_and(security_check_failed())));
    }
    let Some((kind, public_url)) = kind_of(&cookie.method) else {
        failed(FailReason::Unbound);
        return Err(Box::new(clear_and(error_page(
            StatusCode::BAD_REQUEST,
            "Sign-in method not found",
            "That sign-in method is no longer available. Head back and choose one of the listed \
             options.",
        ))));
    };
    if kind != LoginKind::Credential {
        failed(FailReason::SecurityCheck);
        return Err(Box::new(clear_and(error_page(
            StatusCode::BAD_REQUEST,
            "Sign-in unavailable",
            "This sign-in method can't be completed here. Please head back and start again.",
        ))));
    }
    Ok((cookie, public_url, admitted))
}

/// Render what the limiter and the plugin came to.
fn verdict_response(method: &str, verdict: CredentialVerdict) -> Result<Principal, Box<Response>> {
    match verdict {
        CredentialVerdict::Identified(principal) => Ok(principal),
        CredentialVerdict::Declined => credential_outcome(method, LoginOutcome::Reject),
        CredentialVerdict::Outage { retry_after_secs } => {
            credential_outcome(method, LoginOutcome::Outage { retry_after_secs })
        }
        CredentialVerdict::Unfinished => {
            credential_outcome(method, LoginOutcome::SecurityCheckFailed)
        }
        CredentialVerdict::Throttled { retry_after_secs } => {
            Err(Box::new(clear_and(too_many_attempts(retry_after_secs))))
        }
        CredentialVerdict::Unavailable { retry_after_secs } => {
            Err(Box::new(clear_and(provider_unreachable(retry_after_secs))))
        }
        CredentialVerdict::Malformed => Err(Box::new(clear_and(error_page(
            StatusCode::BAD_REQUEST,
            "Sign-in didn't finish",
            "This sign-in didn't complete. Please head back and try again.",
        )))),
    }
}

/// THE THROTTLED ANSWER: one page, one header shape, whichever limiter tripped and whether or not
/// the account exists.
fn too_many_attempts(retry_after_secs: u64) -> Response {
    let mut page = error_page(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many sign-in attempts",
        "Please wait a few minutes, then try again. If this keeps happening, contact your Busbar \
         admin.",
    );
    page.headers_mut().insert(
        header::RETRY_AFTER,
        header::HeaderValue::from(retry_after_secs),
    );
    page
}

fn session_expired() -> Response {
    error_page(
        StatusCode::BAD_REQUEST,
        "Sign-in session expired",
        "Your sign-in session expired or was already used. Head back and start again.",
    )
}

/// Spend the login's state: a cookie completes at most once, fleet-wide. A replay or an outage of
/// the claim store writes one audit row through `door`'s login audit gate. A replay keeps the
/// sender's per-source reservation `admitted` (it counts as the source's failure); an outage
/// returns it (no failure of the sender's).
async fn claim_once(
    door: &AppDoor<'_>,
    cookie: &LoginCookie,
    admitted: &SourceAdmission,
) -> Result<(), Box<Response>> {
    let failed = |reason: FailReason| {
        door.audit(&LoginAudit::Failed {
            method: cookie.method.clone(),
            reason,
        });
    };
    match door.claim(cookie).await {
        StateClaim::Fresh => Ok(()),
        StateClaim::Replayed => {
            failed(FailReason::Replayed);
            Err(clear_and(session_expired()))
        }
        StateClaim::Unavailable => {
            door.guard().refund_admission(admitted);
            failed(FailReason::Outage);
            Err(clear_and(provider_unreachable(None)))
        }
    }
    .map_err(Box::new)
}

fn credential_outcome(method: &str, outcome: LoginOutcome) -> Result<Principal, Box<Response>> {
    match outcome {
        LoginOutcome::Identify(principal) => Ok(principal),
        LoginOutcome::Outage { retry_after_secs } => {
            Err(clear_and(provider_unavailable(method, retry_after_secs)))
        }
        LoginOutcome::Reject => Err(clear_and(error_page(
            StatusCode::UNAUTHORIZED,
            "Sign-in was declined",
            "Those credentials weren't accepted. Please check them and try again.",
        ))),
        _ => Err(clear_and(error_page(
            StatusCode::BAD_GATEWAY,
            "Sign-in didn't finish",
            "This sign-in didn't complete. Please head back and try again.",
        ))),
    }
    .map_err(Box::new)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct LoginCookie {
    method: String,
    /// Always empty: a native door mints its own PKCE and keeps it in its STATE. Kept so cookies
    /// written before keep decoding.
    code_verifier: String,
    state: String,
    nonce: String,
    /// A redirect login's plugin STATE, sealed by the kernel under the method and `state` (never
    /// the plaintext); empty for a credential login. Inside the cookie's MAC like every field.
    /// `#[serde(default)]` keeps older cookies decoding (their callback then fails the security
    /// check: no STATE to hand back).
    #[serde(default)]
    plugin_state: String,
    /// `true` when this login was started as a ROTATE ("Refresh key") — the completing handler mints
    /// with `refresh=true` so the prior token is revoked and a new one issued. `#[serde(default)]`
    /// keeps older cookies decoding.
    #[serde(default)]
    refresh: bool,
    /// When the login began (Unix seconds); the cookie is refused outside
    /// [`LOGIN_COOKIE_MAX_AGE`] of it.
    #[serde(default)]
    iat: u64,
}

/// What seals a login cookie: the MAC key (derived from the signing key) and the time now.
struct CookieSeal {
    key: Arc<StateKey>,
    now: u64,
}

impl CookieSeal {
    fn of(app: &App) -> Self {
        Self::at(app, busbar_kernel::store::now())
    }

    /// The seal at `now`, the clock read its request already took.
    fn at(app: &App, now: u64) -> Self {
        Self {
            key: busbar_kernel::auth::login_limits::state_key(app),
            now,
        }
    }
}

/// How far ahead of this node's clock a cookie's `iat` may be (another node's clock).
const LOGIN_COOKIE_SKEW_SECS: u64 = 60;

impl LoginCookie {
    /// `base64url(JSON) "." base64url(HMAC(state key, base64url(JSON)))`: the method, the state,
    /// the nonce, the sealed plugin STATE, `refresh` and the issue time are all authenticated.
    fn encode(&self, seal: &CookieSeal) -> String {
        sealed(
            &B64.encode(json::to_vec(self).expect("serialize login cookie")),
            seal,
        )
    }
    fn decode(raw: &str, seal: &CookieSeal) -> Option<Self> {
        let (payload, tag) = raw.split_once('.')?;
        if !seal.key.verify(payload.as_bytes(), &B64.decode(tag).ok()?) {
            return None;
        }
        let cookie: Self = json::parse(&B64.decode(payload).ok()?).ok()?;
        let fresh = cookie.iat <= seal.now.saturating_add(LOGIN_COOKIE_SKEW_SECS)
            && seal.now.saturating_sub(cookie.iat) <= u64::from(LOGIN_COOKIE_MAX_AGE);
        fresh.then_some(cookie)
    }
}

/// `payload "." base64url(HMAC(state key, payload))`: the one spelling of a sealed login cookie.
fn sealed(payload: &str, seal: &CookieSeal) -> String {
    let tag = B64.encode(seal.key.sign(payload.as_bytes()));
    format!("{payload}.{tag}")
}

/// The login-cookie decoder for the engine fuzz harness (`fuzz/`; feature `fuzz`, off by default:
/// no shipped build holds it). It adds no logic: the browser's cookie value goes through
/// `LoginCookie::decode` exactly as `read_cookie`'s caller hands it over.
#[cfg(feature = "fuzz")]
pub mod fuzz_entry {
    use std::sync::Arc;

    use base64::Engine as _;
    use busbar_kernel::auth::login_limits::key::StateKey;

    use super::{sealed, CookieSeal, LoginCookie, B64};

    fn seal(material: &[u8], now: u64) -> CookieSeal {
        CookieSeal {
            key: Arc::new(StateKey::derive(material)),
            now,
        }
    }

    /// Whether `raw` is accepted as a login cookie under the state key derived from `material`
    /// at Unix time `now`.
    #[must_use]
    pub fn decode(material: &[u8], now: u64, raw: &str) -> bool {
        LoginCookie::decode(raw, &seal(material, now)).is_some()
    }

    /// The cookie value sealing `body` (any bytes, base64url-encoded as the payload) under the key
    /// derived from `material`: the input that reaches the JSON parse behind the MAC.
    #[must_use]
    pub fn seal_body(material: &[u8], body: &[u8]) -> String {
        sealed(&B64.encode(body), &seal(material, 0))
    }
}

fn set_cookie(value: &str) -> String {
    format!(
        "{LOGIN_COOKIE}={value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={LOGIN_COOKIE_MAX_AGE}"
    )
}

fn clear_cookie() -> String {
    format!("{LOGIN_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0")
}

fn read_cookie(req: &Request<Body>) -> Option<String> {
    let prefix = format!("{LOGIN_COOKIE}=");
    for raw in req.headers().get_all(header::COOKIE) {
        let raw = raw.to_str().ok()?;
        for part in raw.split(';') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix(&prefix) {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn clear_and(mut resp: Response) -> Response {
    resp.headers_mut()
        .append(header::SET_COOKIE, clear_cookie().parse().expect("cookie"));
    resp
}

fn parse_query(q: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(q.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Every hosted-login page: never cached, and never named in a `Referer` (the callback URL that
/// renders the key carries the code and the state).
const NO_STORE_NO_REFERRER: [(header::HeaderName, &str); 2] = [
    (header::CACHE_CONTROL, "no-store"),
    (header::REFERRER_POLICY, "no-referrer"),
];

fn html_no_store(body: String) -> Response {
    (NO_STORE_NO_REFERRER, Page(body)).into_response()
}

fn security_check_failed() -> Response {
    error_page(
        StatusCode::BAD_REQUEST,
        "Sign-in couldn't be verified",
        "We couldn't verify this sign-in (the security check didn't match). Please head back and \
         start again.",
    )
}

const PAGE_START: &str = include_str!("busbar-login.html");

const GLYPH: &str = r##"<svg viewBox="0 0 128 128" xmlns="http://www.w3.org/2000/svg" style="color:#A3E635" aria-hidden="true"><g transform="translate(64 64) scale(1.46) translate(-62 -64)"><g transform="translate(3 0)"><rect x="46" y="39" width="9" height="50" rx="4.5" fill="currentColor"/><g stroke="currentColor" fill="none" stroke-linecap="round" stroke-linejoin="round"><line x1="36" y1="64" x2="41" y2="64" stroke-width="5"/><path d="M60 45 L79 45 Q87 45 87 55" stroke-width="5"/><line x1="60" y1="64" x2="72" y2="64" stroke-width="5"/><path d="M60 83 L79 83 Q87 83 87 73" stroke-width="5"/></g><g fill="currentColor"><circle cx="31" cy="64" r="4.6"/><circle cx="87" cy="55" r="4.6"/><circle cx="76" cy="64" r="4.6"/><circle cx="87" cy="73" r="4.6"/></g></g></g></svg>"##;

fn button_presentation(
    name: &str,
    presentation: Option<&busbar_contract::auth_calls::LoginPresentation>,
) -> (String, String) {
    let Some(presentation) = presentation else {
        return (titlecase(name), GENERIC_ICON.to_string());
    };
    let icon = match &presentation.icon {
        None => GENERIC_ICON.to_string(),
        Some(icon) => {
            let mut svg = format!(
                "<svg class=\"picon\" viewBox=\"0 0 {} {}\" aria-hidden=\"true\">",
                icon.view_box[0], icon.view_box[1]
            );
            for path in &icon.paths {
                svg.push_str(&format!(
                    "<path d=\"{}\" fill=\"{}\"/>",
                    esc(&path.data),
                    esc(&path.fill)
                ));
            }
            svg.push_str("</svg>");
            svg
        }
    };
    (presentation.label.clone(), icon)
}

const GENERIC_ICON: &str = r##"<svg class="picon" viewBox="0 0 16 16" fill="none" aria-hidden="true"><circle cx="6" cy="6" r="3.2" stroke="currentColor" stroke-width="1.4"/><path d="M8.3 8.3l4.2 4.2M10.5 12.5l1.2-1.2M12 11l1.2-1.2" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>"##;

const CHEVRON: &str = r##"<svg class="chev" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M6 4l4 4-4 4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

const ERR_ICON: &str = r##"<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M8 4.5v4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="8" cy="11.4" r="1.05" fill="currentColor"/></svg>"##;

const BACK_ARROW: &str = r##"<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M9.5 4l-4 4 4 4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/><path d="M5.5 8H12" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>"##;

const COPY_ICON: &str = r##"<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.6" stroke="currentColor" stroke-width="1.4"/><path d="M3.4 10.4A1.5 1.5 0 012 9V3.4A1.5 1.5 0 013.4 2H9a1.5 1.5 0 011.4 1.4" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

const LOGOUT_ICON: &str = r##"<svg viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M6.5 2.5H4A1.5 1.5 0 002.5 4v8A1.5 1.5 0 004 13.5h2.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/><path d="M10 10.5L12.5 8 10 5.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/><path d="M12.5 8H6.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>"##;

fn provider_unavailable(method: &str, retry_after_secs: Option<u64>) -> Response {
    tracing::warn!(
        method = %method,
        cause = "identity provider unavailable",
        "sign-in refused (503, retryable): the login plugin answered that the identity provider \
         could not answer"
    );
    provider_unreachable(retry_after_secs)
}

pub const PROVIDER_RETRY_AFTER_SECS: u64 = 5;

pub(crate) const PROVIDER_RETRY_AFTER_MAX_SECS: u64 = 3600;

#[must_use]
pub(crate) fn provider_retry_after(stated: Option<u64>) -> u64 {
    stated.map_or(PROVIDER_RETRY_AFTER_SECS, |s| {
        s.clamp(1, PROVIDER_RETRY_AFTER_MAX_SECS)
    })
}

fn provider_unreachable(retry_after_secs: Option<u64>) -> Response {
    let mut page = error_page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Couldn't reach your provider",
        "We couldn't reach your identity provider to finish signing you in. Please try again \
         shortly.",
    );
    page.headers_mut().insert(
        header::RETRY_AFTER,
        header::HeaderValue::from(provider_retry_after(retry_after_secs)),
    );
    page
}

fn error_page(status: StatusCode, heading: &str, message: &str) -> Response {
    let body = page(&format!(
        "<div class=\"brand\"><span class=\"glyph\">{GLYPH}</span><span class=\"wordmark\">Busbar</span></div>\
         <div class=\"errhead\"><span class=\"erricon\">{ERR_ICON}</span><h1 style=\"margin:0;\">{heading}</h1></div>\
         <p class=\"sub\">{message}</p>\
         <a class=\"backlink\" href=\"/auth/token\">{BACK_ARROW}Back to sign in</a>",
        heading = esc(heading),
        message = esc(message),
    ));
    let mut resp = (status, NO_STORE_NO_REFERRER, Page(body)).into_response();
    // RFC 9110 section 15.5.2: a 401 carries `WWW-Authenticate`; a declined sign-in page keeps
    // its HTML and states core's generic challenge.
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static(busbar_kernel::auth::core_answer::GENERIC_CHALLENGE),
        );
    }
    resp
}

/// The begin of a login this generation left unserved (BUSBAR-3177: its provider's settings name
/// no authorization endpoint): 404, naming the published code the bind warned under.
fn unserved_login() -> Response {
    error_page(
        StatusCode::NOT_FOUND,
        "Sign-in method unavailable",
        &busbar_kernel::diagnostics::coded(
            &busbar_kernel::diagnostics::CONFIG_BROWSER_LOGIN_NO_AUTHORIZE_ORIGIN,
            "this sign-in method is not served on this server; head back and choose one of the \
             listed options, or ask the operator",
        ),
    )
}

fn signed_out() -> Response {
    let body = page(&format!(
        "<div class=\"brand\"><span class=\"glyph\">{GLYPH}</span><span class=\"wordmark\">Busbar</span></div>\
         <div class=\"issued-head\"><span class=\"check\">{LOGOUT_ICON}</span><h1 style=\"margin:0;\">Signed out</h1></div>\
         <p class=\"sub\">Your key is no longer shown here. It still works — sign in again anytime to view or rotate it.</p>\
         <div class=\"providers\"><a class=\"provider\" href=\"/auth/token\" aria-label=\"Sign in again\"><span class=\"plabel\">Sign in again</span>{CHEVRON}</a></div>\
         <p class=\"foot\">Signing out here only ends this browser view; it doesn't revoke your key or your identity-provider session.</p>"
    ));
    clear_and(html_no_store(body))
}

/// The chooser of a generation with bound methods: one button per method.
fn render_chooser(buttons: &[(String, (String, String))], base_url: Option<&str>) -> String {
    let mut body = String::from("<div class=\"providers\">");
    for (name, (label, icon)) in buttons {
        let label = esc(label);
        body.push_str(&format!(
            "<a class=\"provider\" href=\"/auth/token?method={href}\" aria-label=\"Continue with {label}\">{icon}<span class=\"plabel\">Continue with {label}</span>{chev}</a>",
            href = esc(name),
            label = label,
            icon = icon,
            chev = CHEVRON,
        ));
    }
    body.push_str("</div>");
    landing_page(&body, base_url)
}

/// The page of a generation with no bound method, rendered once when its router is assembled
/// (`busbar_kernel::auth::login::seam::LoginSeam::no_login_page`): the no-login notice, and the
/// configured `public_url` when there is one, as 1.5.5's page named it.
fn render_no_login(base_url: Option<&str>) -> String {
    landing_page(
        "<p class=\"sub\">No browser login is configured. Ask your Busbar admin, or use the \
         headless <span class=\"mono\">POST /auth/token</span> exchange.</p>",
        base_url,
    )
}

/// The sign-in landing page around `body` (the buttons or the no-login notice).
fn landing_page(body: &str, base_url: Option<&str>) -> String {
    let footer = match base_url {
        None => String::new(),
        Some(base_url) => format!(
            "<p class=\"foot\">Your key is issued to <b>you</b>, tracked against your own budget, and \
             managed by your Busbar admin. Signing in at <span class=\"mono\">{}</span>.</p>",
            esc(base_url)
        ),
    };
    page(
        &format!(
            "<div class=\"brand\"><span class=\"glyph\">{GLYPH}</span><span class=\"wordmark\">Busbar</span></div>\
             <h1>Get your API key</h1>\
             <p class=\"sub\">Sign in with your organization account. Busbar issues a personal key scoped to your budget.</p>\
             {body}{footer}"
        ),
    )
}

fn render_login_form(
    method: &str,
    presentation: Option<&busbar_contract::auth_calls::LoginPresentation>,
    form: &busbar_contract::auth::LoginForm,
    state: &str,
    base_url: &str,
    refresh: bool,
) -> String {
    let (provider, _) = button_presentation(method, presentation);
    let title = if refresh {
        "Refresh your API key"
    } else {
        "Sign in"
    };
    let mut fields = String::new();
    for f in &form.fields {
        let input_type = match f.kind {
            busbar_contract::auth::FieldKind::Password => "password",
            busbar_contract::auth::FieldKind::Text => "text",
        };
        let required = if f.required { " required" } else { "" };
        fields.push_str(&format!(
            "<label class=\"flabel\">{label}<input class=\"finput\" type=\"{ty}\" name=\"{name}\" \
             autocomplete=\"off\"{req}></label>",
            label = esc(&f.label),
            ty = input_type,
            name = esc(&f.name),
            req = required,
        ));
    }
    let footer = if base_url.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"foot\">Your key is issued to <b>you</b>, tracked against your own budget. \
             Signing in at <span class=\"mono\">{}</span>.</p>",
            esc(base_url)
        )
    };
    page(&format!(
        "<div class=\"brand\"><span class=\"glyph\">{GLYPH}</span><span class=\"wordmark\">Busbar</span></div>\
         <h1>{title}</h1>\
         <p class=\"sub\">Sign in with your {provider} credentials. Busbar issues a personal key scoped to your budget.</p>\
         <form class=\"credform\" method=\"post\" action=\"/auth/token\">\
         <input type=\"hidden\" name=\"{state_field}\" value=\"{state}\">\
         {fields}\
         <button class=\"provider\" type=\"submit\"><span class=\"plabel\">{title}</span></button>\
         </form>{footer}",
        title = esc(title),
        provider = esc(&provider),
        state_field = FORM_STATE_FIELD,
        state = esc(state),
        fields = fields,
        footer = footer,
    ))
}

fn render_key_issued(
    sub: &str,
    group: &str,
    api_key: &str,
    base_url: &str,
    method: &str,
) -> String {
    let refresh_href = format!("/auth/token?method={}&refresh=1", esc(method));
    let team = if group.is_empty() {
        String::new()
    } else {
        format!(" · group <b>{}</b>", esc(group))
    };
    let snippet = format!(
        "<div class=\"snippet mono\"><span class=\"k\">base_url:</span> <span class=\"v\">{}</span><br><span class=\"k\">api_key:&nbsp;</span> <span class=\"v\">{}</span></div>",
        esc(base_url),
        esc(api_key),
    );

    let key_copy = format!(
        "<button type=\"button\" class=\"copy\" aria-label=\"Copy your API key\" data-copy=\"{key}\" onclick=\"bbCopy(this)\">{COPY_ICON}<span class=\"clabel\">Copy</span></button>",
        key = esc(api_key),
    );

    let byok_copy = format!(
        "<button type=\"button\" class=\"copymini\" aria-label=\"Copy the base URL and API key\" data-copy=\"base_url: {url}&#10;api_key: {key}\" onclick=\"bbCopy(this)\">{COPY_ICON}<span class=\"clabel\">Copy</span></button>",
        url = esc(base_url),
        key = esc(api_key),
    );
    page(&format!(
        "<div class=\"brand\"><span class=\"glyph\">{GLYPH}</span><span class=\"wordmark\">Busbar</span></div>\
         <div class=\"issued-head\"><span class=\"check\"><svg viewBox=\"0 0 16 16\" fill=\"none\" aria-hidden=\"true\"><path d=\"M3 8.5l3 3 7-7\" stroke=\"#0f172a\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg></span><h1 style=\"margin:0;\">You're in</h1></div>\
         <p class=\"sub\">Signed in as <span class=\"mono\">{sub}</span>{team}</p>\
         <div class=\"keyrow\"><span class=\"keyval mono\" id=\"key\">{key}</span>{key_copy}</div>\
         <div class=\"reshow\"><svg viewBox=\"0 0 16 16\" fill=\"none\" aria-hidden=\"true\"><path d=\"M2 8a6 6 0 1111.5 2.4\" stroke=\"currentColor\" stroke-width=\"1.4\" stroke-linecap=\"round\"/><path d=\"M13 4v3h-3\" stroke=\"currentColor\" stroke-width=\"1.4\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>Re-showable — <a href=\"{refresh}\">Refresh key</a> to rotate or view it again.</div>\
         <div class=\"useinrow\"><span class=\"usein\">Paste into Cursor or VS Code (BYOK) — base URL + this key:</span>{byok_copy}</div>{snippet}\
         <p class=\"foot\">Manage keys anytime by signing in again.</p>\
         <a class=\"signout\" href=\"/auth/token?logout=1\" aria-label=\"Sign out and hide this key\">{LOGOUT_ICON}Sign out</a>",
        sub = esc(sub),
        team = team,
        key = esc(api_key),
        key_copy = key_copy,
        refresh = refresh_href,
        byok_copy = byok_copy,
        snippet = snippet,
    ))
}

fn page(panel_inner: &str) -> String {
    format!("{PAGE_START}{panel_inner}</div></div></body></html>")
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn titlecase(name: &str) -> String {
    name.split(['-', '_', ' '])
        .filter(|s| !s.is_empty())
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn seam_browser(handle: Arc<AppHandle>, req: Request<Body>) -> Answer<Response> {
    Box::pin(browser(handle, req))
}

fn seam_no_login(handle: Arc<AppHandle>, req: Request<Body>, page: Arc<str>) -> Answer<Response> {
    Box::pin(no_login(handle, req, page))
}

fn seam_credential_form(handle: Arc<AppHandle>, req: Request<Body>) -> Answer<FormAnswer> {
    Box::pin(async move {
        let Some(cookie) = read_cookie(&req) else {
            return Err(Box::new(req));
        };
        let app = handle.load();
        // The socket peer the listener recorded (a native listener keeps it with the request).
        let source = app
            .login_guard()
            .source_of(crate::issuer::peer_of(&req), req.headers());

        let bytes = match credential_form_body(req.into_body()).await {
            Ok(bytes) => bytes,
            Err(status) => return Ok(form_body_refused(status)),
        };
        let form = parse_query(&String::from_utf8_lossy(&bytes));
        Ok(credential_submit(&app, &handle, cookie, form, source).await)
    })
}

/// The answer to a credential form whose body could not be read (`status`: 400, or 413 over the
/// cap).
fn form_body_refused(status: StatusCode) -> Response {
    clear_and(status.into_response())
}

async fn credential_form_body(body: Body) -> Result<bytes::Bytes, StatusCode> {
    axum::body::to_bytes(body, 64 * 1024)
        .await
        .map_err(|error| {
            let cause = std::error::Error::source(&error);
            if cause.is_some_and(|cause| cause.is::<http_body_util::LengthLimitError>()) {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            }
        })
}

pub(crate) const SEAM: LoginSeam = LoginSeam {
    browser: seam_browser,
    no_login: seam_no_login,
    no_login_page: render_no_login,
    credential_form: seam_credential_form,
};

#[cfg(test)]
#[path = "tests/hosted_login_tests.rs"]
mod hosted_login_tests;

#[cfg(test)]
#[path = "tests/hosted_login_challenge_tests.rs"]
mod hosted_login_challenge_tests;
