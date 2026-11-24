// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::borrow::Cow;

use axum::response::{IntoResponse, Response};

/// The current generation's serving issuer: `None` while it is dormant, and then every path
/// answers exactly as no route.
pub(super) fn as_issuer(app: &busbar_kernel::state::App) -> Option<&super::issuer::Issuer> {
    app.issuer().and_then(super::issuer::serving)
}

pub(crate) async fn forward(
    busbar_kernel::state::CurrentApp(app): busbar_kernel::state::CurrentApp,
    mut request: axum::extract::Request,
) -> Response {
    // Before its generation is settled, only its metadata and key set are answered.
    let issuer = app
        .issuer()
        .and_then(|handle| super::issuer::answering(handle, request.uri().path()));
    // A registration is charged to its client address, resolved as the login limiter resolves it
    // (`client_address.trusted_proxies`, `client_address.header`).
    if let Some(issuer) = issuer {
        if request.method() == axum::http::Method::POST
            && request.uri().path() == issuer.identity().register_path()
        {
            let source = app
                .login_guard()
                .source_of(super::issuer::peer_of(&request), request.headers());
            request.extensions_mut().insert(source);
        }
    }
    forward_on(issuer, request).await
}

/// [`forward`] for one generation's serving issuer (`None`: dormant). The pushed authorization
/// request endpoint is no route unless the FAPI 2.0 posture is on; the device authorization
/// endpoint is refused with the OAuth error while no operator approval page can be reached.
pub(crate) async fn forward_on(
    issuer: Option<&super::issuer::Issuer>,
    request: axum::extract::Request,
) -> Response {
    let Some(issuer) = issuer else {
        return not_found();
    };
    let path = request.uri().path();
    if path == crate::config::PAR_PATH && !issuer.identity().fapi2() {
        return not_found();
    }
    if path == crate::config::DEVICE_AUTHORIZATION_PATH && issuer.admin_origin().is_none() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            [
                (axum::http::header::CONTENT_TYPE, "application/json"),
                (axum::http::header::CACHE_CONTROL, "no-store"),
            ],
            super::cold::NO_APPROVAL_PAGE_DEVICE,
        )
            .into_response();
    }
    into_axum(issuer.handle(request).await)
}

fn into_axum(response: oauth_as::http::Response) -> Response {
    response
        .map(|body| axum::body::Body::from(body.into_bytes()))
        .into_response()
}

/// `GET {issuer}/authorize` — [`forward`], with the two things a BROWSER endpoint owes a browser.
///
/// 1. **A pushed request is decided before `oauth-as` sees it.** Under RFC 9126 the URL carries only
///    `client_id` and `request_uri`, and `oauth-as` spends the handle on arrival. Sent to the
///    library undecided, the request would be spent by merely loading the page, and the operator's
///    answer would come back to a handle that no longer exists. So an undecided pushed request goes
///    straight to the consent screen, and reaches the library only once an approval or a refusal is staked for
///    it — one-time use enforced at the point of authorization (FAPI 2.0 s5.3.2.2 NOTE 3). A
///    `request_uri` this store does not hold, or one presented by a client that did not push it,
///    goes to the library, which refuses it.
/// 2. **A refusal is a page.** `oauth-as` answers a request it will not redirect (RFC 6749
///    s4.1.2.1: never to an unvalidated `redirect_uri`) with a direct JSON error, which a browser
///    shows as raw text. The same status and the same error code go back as HTML instead.
pub(crate) async fn authorize(
    busbar_kernel::state::CurrentApp(app): busbar_kernel::state::CurrentApp,
    request: axum::extract::Request,
) -> Response {
    authorize_on(as_issuer(&app), request).await
}

/// [`authorize`] for one generation's serving issuer (`None`: dormant). While no operator
/// approval page can be reached every request is refused with the OAuth error, as a page, and
/// never sent to its unvalidated `redirect_uri`.
pub(crate) async fn authorize_on(
    issuer: Option<&super::issuer::Issuer>,
    request: axum::extract::Request,
) -> Response {
    let Some(issuer) = issuer else {
        return not_found();
    };
    let Some(consent_url) = issuer.consent_url() else {
        let page = super::cold::authorization_error_page(
            axum::http::StatusCode::FORBIDDEN,
            super::cold::NO_APPROVAL_PAGE_AUTHORIZE,
        );
        return (
            axum::http::StatusCode::FORBIDDEN,
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            crate::page::Page(page),
        )
            .into_response();
    };
    // 3. **The starting browser is named by its start cookie S** (#140), minted here only if it has
    //    none, and never stored: an unauthenticated endpoint must not fill the session table.
    let (start, minted) = match super::consent::start_of(request.headers()) {
        Some(start) => (start, false),
        None => match super::consent::new_handle() {
            Some(start) => (start, true),
            None => return no_entropy(),
        },
    };
    // 4. **The one-time T the consent page appended is removed VERBATIM** before the library sees
    //    the request: the stake's key is computed from the request's exact bytes.
    let (request, handle) = match without_handle(request) {
        Ok(split) => split,
        Err(refused) => return *refused,
    };
    let browser = super::consent::Browser {
        session: super::consent::session_of(&start),
        handle,
    };
    let undecided = match GateInputs::of(&request) {
        Some(gate) => pushed_request_gate(issuer, gate, &browser, &consent_url).await,
        None => None,
    };
    let mut response = match undecided {
        Some(undecided) => into_axum(undecided),
        None => error_page(issuer.authorize(request, browser).await),
    };
    if minted {
        let Ok(cookie) = super::consent::start_cookie(issuer.identity(), &start) else {
            return not_representable();
        };
        response
            .headers_mut()
            .append(axum::http::header::SET_COOKIE, cookie);
    }
    response
}

/// The request without its trailing `busbar_consent=<T>`, and T.
fn without_handle(
    request: axum::extract::Request,
) -> Result<(axum::extract::Request, Option<super::consent::Handle>), Box<Response>> {
    let split = request
        .uri()
        .path_and_query()
        .and_then(|pq| super::consent::split_handle(pq.as_str()))
        .and_then(|(base, handle)| {
            Some((
                base.parse::<axum::http::Uri>(),
                super::consent::Handle::of(handle)?,
            ))
        });
    let Some((uri, handle)) = split else {
        return Ok((request, None));
    };
    let Ok(uri) = uri else {
        return Err(Box::new(
            (
                axum::http::StatusCode::BAD_REQUEST,
                [(axum::http::header::CACHE_CONTROL, "no-store")],
                crate::page::Page(PAGE_NO_REQUEST),
            )
                .into_response(),
        ));
    };
    let (mut parts, body) = request.into_parts();
    parts.uri = uri;
    Ok((
        axum::extract::Request::from_parts(parts, body),
        Some(handle),
    ))
}

/// What the pushed-request gate reads off the request, borrowed from its URI.
struct GateInputs<'q> {
    client_id: Cow<'q, str>,
    request_uri: Cow<'q, str>,
    target: &'q str,
}

impl<'q> GateInputs<'q> {
    fn of(request: &'q axum::extract::Request) -> Option<Self> {
        let (mut client_id, mut request_uri) = (None, None);
        for (name, value) in form_urlencoded_pairs(request.uri().query()?) {
            let slot = match &*name {
                "client_id" => &mut client_id,
                "request_uri" => &mut request_uri,
                _ => continue,
            };
            if slot.is_none() {
                *slot = Some(value);
            }
        }
        Some(Self {
            client_id: client_id?,
            request_uri: request_uri?,
            target: request.uri().path_and_query()?.as_str(),
        })
    }
}

/// A pushed request reaches the library only once an answer is staked for it under THIS browser's
/// consent session WITH the T it came back with: a wrong or missing T never reaches the library,
/// so it cannot burn the one-time `request_uri`.
async fn pushed_request_gate(
    issuer: &super::issuer::Issuer,
    gate: GateInputs<'_>,
    browser: &super::consent::Browser,
    consent_url: &str,
) -> Option<oauth_as::http::Response> {
    let pushed = issuer.pushed(&gate.request_uri).await?;
    if pushed.client_id != *gate.client_id {
        return None;
    }
    let key = super::consent::pushed_key(&gate.client_id, &gate.request_uri);
    let decided = match &browser.handle {
        Some(handle) => {
            issuer
                .is_staked(
                    &browser.session,
                    &super::consent::handled_key(key, handle.as_str()),
                )
                .await
        }
        None => false,
    };
    if decided {
        return None;
    }
    Some(super::consent::login_redirect(
        consent_url,
        gate.target,
        &browser.session,
    ))
}

fn error_page(response: oauth_as::http::Response) -> Response {
    let json = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if !response.status().is_client_error() || !json {
        return into_axum(response);
    }
    let (parts, body) = response.into_parts();
    let page = super::cold::authorization_error_page(parts.status, &body.into_bytes());
    (
        parts.status,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        crate::page::Page(page),
    )
        .into_response()
}

pub(super) fn unresolved_grant(error: &oauth_as::store::StorageError) -> Response {
    tracing::warn!(%error, "oauth_as: the consent grant could not be resolved");
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        crate::page::Page(PAGE_UNRESOLVED_GRANT),
    )
        .into_response()
}

pub(super) fn query_value<'t>(target: &'t str, name: &str) -> Option<Cow<'t, str>> {
    form_urlencoded_pairs(target.split_once('?')?.1)
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

pub(super) struct Pending<'t> {
    pub(super) client_id: Cow<'t, str>,
    /// The name the client registered under, as it asserted it (`client_name`): nothing checked
    /// it but that it is not the deployment's, so the page labels it self-asserted.
    pub(super) client_name: Option<String>,

    pub(super) scope: crate::issuer::Granted<'t>,
    /// The host the credential is sent to: the request's `redirect_uri`, the pushed request's, or,
    /// when the request names none, the one URI the client registered (RFC 6749 s3.1.2.3), which
    /// is where the library sends it.
    pub(super) redirect_host: String,

    pub(super) revisit: bool,
}

pub(super) async fn pending_request<'t>(
    issuer: &super::issuer::Issuer,
    target: &'t str,
) -> Result<Pending<'t>, oauth_as::store::StorageError> {
    let (client_id, scope, redirect_uri) =
        client_and_scope_of(target).unwrap_or((Cow::Borrowed("(unnamed)"), None, None));
    let registered = issuer.registered(&client_id).await?;
    let registered = registered.as_deref();
    let mut pushed = None;
    if let Some(handle) = query_value(target, "request_uri") {
        if let Some(p) = issuer
            .pushed(&handle)
            .await
            .filter(|p| p.client_id == *client_id)
        {
            let revisit = issuer.mark_pushed_shown(&handle).await;
            pushed = Some((p, revisit));
        }
    }
    let (requested, redirect_host, revisit) = match pushed {
        Some((p, revisit)) => (
            p.scope.map(Cow::Owned),
            destination_of(&p.redirect_uri),
            revisit,
        ),
        None => {
            // RFC 6749 s3.1.2.3: a request that names no redirect URI is sent to the client's one
            // registered URI (and refused when it registered several), as the library sends it.
            let effective = match (&redirect_uri, registered) {
                (Some(named), _) => Some(&**named),
                (None, Some(client)) => match client.redirect_uris.as_slice() {
                    [only] => Some(only.as_str()),
                    _ => None,
                },
                (None, None) => None,
            };
            (
                scope,
                effective.map(destination_of).unwrap_or_default(),
                false,
            )
        }
    };
    Ok(Pending {
        scope: crate::issuer::granted_for(registered, requested)?,
        client_name: registered.and_then(|client| client.name.clone()),
        client_id,
        redirect_host,
        revisit,
    })
}

/// Where a redirect URI sends the credential, as the consent page names it: its host (and port),
/// or the URI itself when it names no network host (a native app's private-use scheme).
fn destination_of(redirect_uri: &str) -> String {
    let host = host_of(redirect_uri);
    if host.is_empty() {
        return String::from(redirect_uri);
    }
    host
}

pub(super) fn is_local_path(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next() == Some(b'/')
        && !matches!(bytes.next(), Some(b'/' | b'\\'))
        && !value
            .chars()
            .any(|c| c == '\\' || c.is_control() || c.is_whitespace())
}

/// The request's `client_id`, `scope` and `redirect_uri`, each its first occurrence.
pub(super) fn client_and_scope_of(target: &str) -> Option<ClientScopeRedirect<'_>> {
    let query = target.split_once('?')?.1;
    let mut client_id = None;
    let mut scope = None;
    let mut redirect_uri = None;
    for (name, value) in form_urlencoded_pairs(query) {
        let slot = match &*name {
            "client_id" => &mut client_id,
            "scope" => &mut scope,
            "redirect_uri" => &mut redirect_uri,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(value);
        }
    }
    Some((client_id?, scope, redirect_uri))
}

pub(super) type ClientScopeRedirect<'t> =
    (Cow<'t, str>, Option<Cow<'t, str>>, Option<Cow<'t, str>>);

fn host_of(redirect_uri: &str) -> String {
    let Ok(parts) = busbar_contract::net::parse_url(redirect_uri) else {
        return String::new();
    };

    if busbar_contract::net::target_host(redirect_uri).is_none() {
        return String::new();
    }
    // Into the parse's own host text: bracketed when it is an IPv6 literal, the port appended.
    let mut host = parts.host;
    if host.contains(':') {
        host.insert(0, '[');
        host.push(']');
    }
    if let Some(port) = parts.port {
        use std::fmt::Write as _;
        let _ = write!(host, ":{port}");
    }
    host
}

/// A query's `name=value` pairs, read lazily and decoded as forms decode them: a component with no
/// `+` or `%` is borrowed as written.
pub(super) fn form_urlencoded_pairs(
    query: &str,
) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> + '_ {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (form_decoded(k), form_decoded(v)))
}

/// One form component: `+` is a space and every `%XX` escape is decoded by percent-encoding (a `%`
/// short of two hex digits stays); invalid UTF-8 is replaced. `+` is not a hex digit, so no escape
/// spans a `+`.
fn form_decoded(s: &str) -> Cow<'_, str> {
    if !s.contains(['+', '%']) {
        return Cow::Borrowed(s);
    }
    // Each `+` is a space; the runs between are decoded one by one (no escape spans a `+`).
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    for (at, run) in s.split('+').enumerate() {
        if at > 0 {
            out.push(b' ');
        }
        out.extend(percent_encoding::percent_decode_str(run));
    }
    Cow::Owned(match String::from_utf8(out) {
        Ok(text) => text,
        Err(invalid) => replaced_in_place(invalid.into_bytes()),
    })
}

/// `bytes` with each invalid UTF-8 sequence replaced by U+FFFD exactly as
/// `String::from_utf8_lossy` replaces them, in the decoded buffer itself: it grows once by what
/// the replacements add, the bytes move to its end, and are written back from the front. The
/// write never overtakes the read: what the replacements still to come add is always between
/// them, and each adds at least nothing (an invalid sequence is 1 to 3 bytes, U+FFFD is 3).
fn replaced_in_place(mut bytes: Vec<u8>) -> String {
    const REPLACEMENT: &[u8] = "\u{fffd}".as_bytes();
    let extra: usize = bytes
        .utf8_chunks()
        .map(|chunk| match chunk.invalid().len() {
            0 => 0,
            n => REPLACEMENT.len().saturating_sub(n),
        })
        .sum();
    let len = bytes.len();
    bytes.resize(len + extra, 0);
    bytes.copy_within(..len, extra);
    let (mut read, mut write) = (extra, 0);
    while read < bytes.len() {
        let (valid, invalid) = match std::str::from_utf8(&bytes[read..]) {
            Ok(rest) => (rest.len(), 0),
            Err(e) => (
                e.valid_up_to(),
                e.error_len()
                    .unwrap_or_else(|| bytes.len() - read - e.valid_up_to()),
            ),
        };
        bytes.copy_within(read..read + valid, write);
        read += valid;
        write += valid;
        if invalid > 0 {
            bytes[write..write + REPLACEMENT.len()].copy_from_slice(REPLACEMENT);
            read += invalid;
            write += REPLACEMENT.len();
        }
    }
    bytes.truncate(write);
    String::from_utf8(bytes).unwrap_or_default()
}

pub(super) fn no_entropy() -> Response {
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        crate::page::Page(PAGE_NO_SESSION),
    )
        .into_response()
}

pub(super) fn not_representable() -> Response {
    (
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        crate::page::Page(PAGE_NO_SESSION),
    )
        .into_response()
}

pub(super) fn not_found() -> Response {
    (
        axum::http::StatusCode::NOT_FOUND,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        r#"{"error":"not_found"}"#,
    )
        .into_response()
}

pub(super) const PAGE_NO_REQUEST: &str = "<!doctype html><meta charset=utf-8><title>busbar</title>\
    <p>There is no authorization request waiting. Start the login from your client.</p>";

pub(super) const PAGE_NO_SESSION: &str = "<!doctype html><meta charset=utf-8><title>busbar</title>\
    <p>This server could not start a session. Try again, and tell your operator if it persists.</p>";

const PAGE_UNRESOLVED_GRANT: &str = "<!doctype html><meta charset=utf-8><title>busbar</title>\
    <p>This server could not resolve the requested permissions. Try again, and tell your operator \
    if it persists.</p>";

/// Text made safe for HTML as it is written into the page.
pub(super) struct Escaped<'a>(pub(super) &'a str);

impl std::fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut rest = self.0;
        while let Some(at) = rest.find(['&', '<', '>', '"', '\'']) {
            f.write_str(&rest[..at])?;
            f.write_str(match rest.as_bytes()[at] {
                b'&' => "&amp;",
                b'<' => "&lt;",
                b'>' => "&gt;",
                b'"' => "&quot;",
                _ => "&#39;",
            })?;
            rest = &rest[at + 1..];
        }
        f.write_str(rest)
    }
}

#[cfg(test)]
#[path = "tests/percent_decode_tests.rs"]
mod percent_decode_tests;

#[cfg(test)]
#[path = "tests/consent_host_tests.rs"]
mod consent_host_tests;

#[cfg(test)]
#[path = "tests/local_path_tests.rs"]
mod local_path_tests;

#[cfg(test)]
#[path = "tests/consent_resolution_tests.rs"]
mod consent_resolution_tests;

#[cfg(test)]
#[path = "tests/form_codec_tests.rs"]
mod form_codec_tests;
