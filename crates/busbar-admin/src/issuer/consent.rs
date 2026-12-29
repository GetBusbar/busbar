// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operator's consent (rc1's `consent`, `routes` and `operator`): `/authorize` on the data listener binds the
//! starting browser by a start cookie S and sends it to the consent page on the admin listener; the operator's
//! answer there is staked under the browser's session (SHA-256 of S) and a one-time T, and the browser comes back to
//! `/authorize` with T, where the library's approval hook spends the stake. Nothing is approved for a browser that
//! did not start the request, nor twice.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use busbar_engine::pipeline::Opened;
use busbar_host::carriers::Request;
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::records::Records;
use oauth_as::http::{ApprovalDecision, ApprovalRequest, Body};
use oauth_as::store::{Storage as _, StorageError};
use oauth_as::DeviceApprovalError;

use super::cimd::Found;
use super::Issuer;

/// The start cookie S, scoped to `/authorize` so it never reaches the admin listener's pages.
const START_COOKIE: &str = "busbar_as_start";
/// The query parameter that carries T back to `/authorize`.
const HANDLE_PARAM: &str = "busbar_consent";
const CONSENT_FORM_COOKIE: &str = "busbar_as_consent";
pub const CONSENT_PATH: &str = "/oauth/consent";
const SESSION_TTL: Duration = Duration::from_secs(600);
const MAX_SESSIONS: usize = 64;
/// The one resource owner of the issuer's grants: the operator who approves them.
const SUBJECT: &str = "busbar-operator";
/// The subject of a browser no operator has answered for yet.
const PENDING: &str = "\u{0}pending";
/// The browser's session and T, lent to the library's hooks as request fields. A caller's own fields of these
/// names are dropped before the request reaches the library.
pub(super) const SESSION_FIELD: &str = "x-busbar-consent-session";
pub(super) const HANDLE_FIELD: &str = "x-busbar-consent-handle";

const PAGE_NO_REQUEST: &str = "<!doctype html><meta charset=utf-8><title>busbar</title><p>There is no authorization request waiting. Start the login from your client.</p>";
/// The consent page's notice that this pushed request was shown before (rc1's revisit mark).
const PAGE_REVISIT: &str = "<p id=\"revisit\">This request was shown before.</p>";
const PAGE_NO_SESSION: &str = "<!doctype html><meta charset=utf-8><title>busbar</title><p>This server could not start a session. Try again, and tell your operator if it persists.</p>";
const PAGE_STORE_DOWN: &str = "<!doctype html><meta charset=utf-8><title>busbar</title><p>This server could not reach its records. Try again, and tell your operator if it persists.</p>";
const PAGE_UNRESOLVED_GRANT: &str = "<!doctype html><meta charset=utf-8><title>busbar</title><p>This server could not resolve the requested permissions. Try again, and tell your operator if it persists.</p>";
const PAGE_FORBIDDEN: &str = "<!doctype html><meta charset=utf-8><title>busbar</title><p>This form has expired or did not come from this page. Go back, reload it and try again.</p>";
const NO_APPROVAL_PAGE: &[u8] = br#"{"error":"access_denied","error_description":"this server has no operator approval page a browser can reach (admin_listen is not a loopback address)"}"#;

/// The consent sessions (session id: the operator, until when) and the answers staked for them, as the library's
/// synchronous hooks read them: process memory, bounded, filled from the store before each `/authorize` (rc1's
/// `prepare`). The store is the authority: a session, a stake and a consent form are kept there first.
#[derive(Default)]
pub(super) struct Sessions {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    live: HashMap<String, (&'static str, Instant)>,
    staked: HashMap<String, Vec<([u8; 32], bool)>>,
}

impl Sessions {
    busbar_engine::impl_one! {
        fn inner(&self) -> std::sync::MutexGuard<'_, Inner> { crate::lock_of(&self.inner) }
        fn open(&self, id: &str) { let mut inner = self.inner(); let now = Instant::now(); inner.live.retain(|_, (_, until)| *until > now); if inner.live.len() >= MAX_SESSIONS { if let Some(oldest) = inner.live.iter().min_by_key(|(_, (_, u))| *u).map(|(id, _)| id.clone()) { inner.live.remove(&oldest); } } inner.live.insert(id.to_owned(), (SUBJECT, now + SESSION_TTL)); let Inner { live, staked, .. } = &mut *inner; staked.retain(|id, _| live.contains_key(id)); }
        fn subject(&self, id: &str) -> Option<&'static str> { let inner = self.inner(); let (subject, until) = inner.live.get(id)?; (*until > Instant::now()).then_some(*subject) }
        fn stake(&self, id: &str, key: [u8; 32], approve: bool) { let mut inner = self.inner(); if inner.live.contains_key(id) { let pending = inner.staked.entry(id.to_owned()).or_default(); match pending.iter_mut().find(|(k, _)| *k == key) { Some(slot) => slot.1 = approve, None => pending.push((key, approve)), } } }
        fn staked(&self, id: &str, key: &[u8; 32]) -> bool { self.inner().staked.get(id).is_some_and(|p| p.iter().any(|(k, _)| k == key)) }
        fn spend(&self, id: &str, key: &[u8; 32]) -> Option<bool> { let mut inner = self.inner(); let pending = inner.staked.get_mut(id)?; let at = pending.iter().position(|(k, _)| k == key)?; Some(pending.swap_remove(at).1) }
    }
}

busbar_engine::impl_one! {
    fn handled_key(client_id: &str, target: &str, handle: &str) -> [u8; 32] { busbar_crypto::sha256_parts(&[client_id.as_bytes(), "\u{1f}\u{1d}".as_bytes(), target.as_bytes(), "\u{1f}\u{1c}".as_bytes(), handle.as_bytes()]) }
    fn new_handle() -> Option<String> { Some(codec::hex_lower(&busbar_crypto::random::<32>().ok()?)) }
    fn is_handle(value: &str) -> bool { value.len() == 64 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) }
    fn session_of(start: &str) -> String { codec::hex_lower(&busbar_crypto::sha256(start.as_bytes())) }
}

/// The first `name=` value among the head's `Cookie` fields.
fn cookie<'h>(head: Records<'h>, name: &str) -> Option<&'h str> {
    head.flatten()
        .filter(|rec| rec.tag == busbar_plugin_sdk::records::tag::PAIR)
        .filter_map(|rec| rec.pair().ok())
        .filter(|(field, _)| field.eq_ignore_ascii_case("cookie"))
        .filter_map(|(_, value)| std::str::from_utf8(value).ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.split_once('='))
        .find(|(n, _)| n.trim() == name)
        .map(|(_, value)| value.trim())
}

/// The trailing `busbar_consent=<T>` split off verbatim: `(the request as it was, T)`.
fn split_handle(target: &str) -> Option<(&str, &str)> {
    let at = target.len().checked_sub(64)?;
    let (head, handle) = (target.get(..at)?, target.get(at..)?);
    if !is_handle(handle) {
        return None;
    }
    let head = head.strip_suffix('=')?.strip_suffix(HANDLE_PARAM)?;
    let base = head.strip_suffix('&').or_else(|| head.strip_suffix('?'))?;
    Some((base, handle))
}

/// The form-decoded pairs of a query.
pub(super) fn pairs(query: &str) -> impl Iterator<Item = (String, String)> + '_ {
    let decode = |s: &str| {
        let bytes = codec::percent_decode_lossy(s.as_bytes(), true);
        String::from_utf8_lossy(&bytes).into_owned()
    };
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(move |(k, v)| (decode(k), decode(v)))
}

busbar_engine::impl_one! {
    pub(super) fn query_value(target: &str, name: &str) -> Option<String> { pairs(target.split_once('?')?.1).find(|(k, _)| k == name).map(|(_, v)| v) }
    fn is_local_path(value: &str) -> bool { let mut b = value.bytes(); b.next() == Some(b'/') && !matches!(b.next(), Some(b'/' | b'\\')) && value.bytes().all(|b| (0x21..=0x7e).contains(&b)) && !value.chars().any(|c| c == '\\' || c.is_control() || c.is_whitespace()) }
}

/// HTML-escaped text.
struct Escaped<'a>(&'a str);

impl std::fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for c in self.0.chars() {
            match c {
                '&' => f.write_str("&amp;")?,
                '<' => f.write_str("&lt;")?,
                '>' => f.write_str("&gt;")?,
                '"' => f.write_str("&quot;")?,
                '\'' => f.write_str("&#39;")?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

/// An HTML page (rc1's `Page`: never framed, never cached).
fn page(status: u16, html: String) -> Opened {
    Opened {
        status,
        kind: b"text/html; charset=utf-8".to_vec(),
        fields: [
            ("x-frame-options", "DENY"),
            ("content-security-policy", "frame-ancestors 'none'"),
            ("cache-control", "no-store"),
            ("referrer-policy", "no-referrer"),
        ]
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
        .collect(),
        body: html,
    }
}

/// A `503` for a store that could not do `what`, its cause logged.
fn store_down(what: &str, why: &StorageError) -> Opened {
    super::say("WARN", &format!("the store could not {what}: {why}"));
    page(503, PAGE_STORE_DOWN.to_owned())
}

busbar_engine::impl_one! {
    /// Where a redirect URI sends the credential: an `https` one by its host, any other whole, since its host alone
    /// would hide which app or local listener receives it.
    fn destination(uri: String) -> String { let host = uri.parse::<http::Uri>().ok().filter(|_| scheme_of(&uri).eq_ignore_ascii_case("https")).and_then(|u| { u.authority().map(|a| a.as_str().rsplit('@').next().unwrap_or_default().to_owned()) }); host.filter(|h| !h.is_empty()).unwrap_or(uri) }
}

fn scheme_of(uri: &str) -> &str {
    uri.split_once(':').map_or("", |(scheme, _)| scheme)
}

/// A `302` to `location`, never cached and naming no referrer.
fn found(location: &str) -> Opened {
    let mut opened = page(302, String::new());
    opened.fields = vec![
        ("location".to_owned(), location.as_bytes().to_vec()),
        ("cache-control".to_owned(), b"no-store".to_vec()),
        ("referrer-policy".to_owned(), b"no-referrer".to_vec()),
    ];
    opened
}

/// rc1's authorization error page over the library's JSON refusal.
fn error_page(status: u16, body: &[u8]) -> Opened {
    use busbar_plugin_sdk::json;
    let err = json::parse_value(body).ok();
    let get = |k| {
        err.as_ref()
            .and_then(|d| d.get(k))
            .and_then(json::Value::as_str)
    };
    let code = get("error").map_or_else(|| format!("HTTP {status}"), str::to_owned);
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>busbar — authorization error</title>\
         <h1>Authorization error</h1><p>error: <code>{}</code></p><p>{}</p>",
        Escaped(&code),
        Escaped(get("error_description").unwrap_or_default())
    );
    let mut opened = page(status, html);
    opened.fields.retain(|(n, _)| {
        matches!(
            n.as_str(),
            "x-frame-options" | "content-security-policy" | "cache-control"
        )
    });
    opened
}

/// The library's subject hook: the operator for a session they answered for, else the pending subject.
pub(super) fn subject(
    sessions: std::sync::Arc<Sessions>,
) -> impl Fn(&http::HeaderMap) -> Option<String> + Send + Sync + 'static {
    move |headers| {
        let session = headers.get(SESSION_FIELD).and_then(|v| v.to_str().ok());
        let subject = session.and_then(|session| sessions.subject(session));
        Some(subject.unwrap_or(PENDING).to_owned())
    }
}

/// The library's approval hook: the operator's staked answer for this exact request and T, spent once; else the
/// browser goes to the consent page.
pub(super) fn approval(
    sessions: std::sync::Arc<Sessions>,
    consent_url: String,
) -> impl Fn(&ApprovalRequest<'_>) -> ApprovalDecision + Send + Sync + 'static {
    move |request| {
        let field = |name: &str| request.headers.get(name).and_then(|v| v.to_str().ok());
        let Some(session) = field(SESSION_FIELD) else {
            return ApprovalDecision::Respond(Box::new(response(page(
                400,
                PAGE_NO_REQUEST.to_owned(),
            ))));
        };
        let target = request.uri.path_and_query().map_or("", |pq| pq.as_str());
        let answered = request.subject != PENDING && sessions.subject(session).is_some();
        if let (true, Some(handle)) = (answered, field(HANDLE_FIELD)) {
            let key = handled_key(request.client_id.as_str(), target, handle);
            match sessions.spend(session, &key) {
                Some(true) => return ApprovalDecision::Approve,
                Some(false) => return ApprovalDecision::Deny,
                None => {}
            }
        }
        let location = consent_location(&consent_url, target, session);
        ApprovalDecision::Respond(Box::new(response(found(&location))))
    }
}

/// The consent page for `target`, answered under the browser's `session`.
fn consent_location(consent_url: &str, target: &str, session: &str) -> String {
    let mut location = String::with_capacity(consent_url.len() + target.len() + 96);
    location.push_str(consent_url);
    location.push_str("?return=");
    codec::push_percent_encoded(&mut location, target.as_bytes(), b"");
    location.push_str("&ref=");
    location.push_str(session);
    location
}

/// An [`Opened`] as the library's response (what a hook answers with).
fn response(opened: Opened) -> oauth_as::http::Response {
    let mut builder = http::Response::builder()
        .status(opened.status)
        .header(http::header::CONTENT_TYPE, opened.kind.as_slice());
    for (name, value) in &opened.fields {
        builder = builder.header(name.as_str(), value.as_slice());
    }
    builder.body(Body::from(opened.body)).unwrap_or_else(|_| {
        let mut refused = http::Response::new(Body::empty());
        *refused.status_mut() = http::StatusCode::BAD_GATEWAY;
        refused
    })
}

impl Issuer {
    busbar_engine::impl_one! {
        /// rc1's `prepare`: the browser session the store holds an answer for is live here, and the answer staked for
        /// this exact request and T is spent from the store into memory, where the approval hook takes it.
        async fn prepare(&self, session: &str, target: &str, handle: Option<&str>) -> Result<(), StorageError> { let store = self.server.store(); if store.session_subject(session).await?.as_deref() != Some(SUBJECT) { return Ok(()); } self.sessions.open(session); let (Some(handle), Some(client_id)) = (handle, query_value(target, "client_id")) else { return Ok(()); }; let key = handled_key(&client_id, target, handle); if let Some(approve) = store.spend(session, &key).await? { self.sessions.stake(session, key, approve); } Ok(()) }
    }

    /// rc1's `pushed_request_gate`: a PENDING pushed request of the named client reaches the library only once an
    /// answer is staked for it under THIS browser's session and the T it came back with; else the library would spend
    /// the one-time `request_uri` before the operator answered (RFC 9126 s4), so the browser goes to consent first.
    /// A pending request another client (or none) names, or one beside a request object, is refused here, never handed to the library's take (whose
    /// restore would race the rightful browser's); a peek the store could not answer is a 503. `None`: not gated.
    async fn pushed_gate(
        &self,
        (url, session): (&str, &str),
        target: &str,
        handle: Option<&str>,
    ) -> Option<Opened> {
        let uri = query_value(target, "request_uri")?;
        let pushed = match self.server.store().pushed(&uri).await {
            Ok(pushed) => pushed,
            Err(e) => return Some(store_down("read a pushed request", &e)),
        };
        let client_id = pushed?.client_id;
        // A request object beside it (RFC 9126 s4) is refused too: the library would spend the handle ignoring it.
        let named = query_value(target, "client_id");
        if named.as_deref() != Some(client_id.as_str()) {
            return Some(error_page(400, br#"{"error":"invalid_request_uri","error_description":"request_uri does not belong to this client"}"#));
        }
        if query_value(target, "request").is_some() {
            return Some(error_page(400, br#"{"error":"invalid_request","error_description":"request and request_uri may not both be present"}"#));
        }
        let key = |h: &str| handled_key(client_id.as_str(), target, h);
        let answered = handle.is_some_and(|h| self.sessions.staked(session, &key(h)));
        (!answered).then(|| found(&consent_location(url, target, session)))
    }

    /// `/authorize`: the starting browser bound (its start cookie, minted when it has none), the request handed to
    /// the library with its session and T, a JSON refusal shown as rc1's error page.
    pub(super) async fn authorize(&self, method: &str, target: &str, request: &Request) -> Opened {
        if self.consent_url.is_none() {
            return error_page(403, NO_APPROVAL_PAGE);
        }
        let held = cookie(Records::new(&request.head), START_COOKIE).filter(|s| is_handle(s));
        let (start, minted) = match held {
            Some(start) => (start.to_owned(), false),
            None => match new_handle() {
                Some(start) => (start, true),
                None => return page(503, PAGE_NO_SESSION.to_owned()),
            },
        };
        let (target, handle) = split_handle(target).map_or((target, None), |(t, h)| (t, Some(h)));
        let session = session_of(&start);
        if let Err(e) = self.prepare(&session, target, handle).await {
            return store_down("read the operator's answer", &e);
        }
        // HEAD too: the library answers it through its GET handler, spending the handle alike.
        let gate = self
            .consent_url
            .as_deref()
            .filter(|_| matches!(method, "GET" | "HEAD"));
        let gated = match gate {
            Some(url) => self.pushed_gate((url, &session), target, handle).await,
            None => None,
        };
        let mut opened = match gated {
            Some(gated) => gated,
            None => {
                let browser = Some((session.as_str(), handle));
                self.through(method, target, request, browser).await
            }
        };
        let json = opened.kind.starts_with(b"application/json");
        if opened.status >= 400 && json {
            opened = error_page(opened.status, opened.body.as_bytes());
        }
        if minted {
            let jar = session_cookie(START_COOKIE, &start, "/authorize", &self.origin);
            opened.fields.push(jar);
        }
        opened
    }

    /// The operator's consent page on the admin listener (`GET`/`POST /oauth/consent`), for an operator the admin
    /// chain verified; `None` for any other path.
    pub async fn operator(&self, method: &str, target: &str, request: &Request) -> Option<Opened> {
        let path = target.split_once('?').map_or(target, |(path, _)| path);
        let admin_origin = self.admin_origin.as_deref()?;
        if path == super::OPERATOR_DEVICE_PATH {
            return Some(match method {
                "GET" => self.device_screen(target, admin_origin).await,
                "POST" => self.device_submit(request, admin_origin).await,
                _ => page(405, PAGE_NO_REQUEST.to_owned()),
            });
        }
        if path != CONSENT_PATH {
            return None;
        }
        Some(match method {
            "GET" => self.consent_screen(target, admin_origin).await,
            "POST" => self.consent_submit(request, admin_origin).await,
            _ => page(405, PAGE_NO_REQUEST.to_owned()),
        })
    }

    busbar_engine::impl_one! {
        async fn open_form_session(&self, key_for: impl FnOnce(&str) -> String) -> Result<(String, String), Opened> { let (Some(form), Some(csrf)) = (new_handle(), new_handle()) else { return Err(page(503, PAGE_NO_SESSION.to_owned())); }; let key = busbar_crypto::sha256(key_for(&csrf).as_bytes()); let store = self.server.store(); let down = |e: StorageError| store_down("keep a form's session", &e); let opened = store.open_session(&form, SUBJECT, SESSION_TTL).await; opened.map_err(down)?; let staked = store.stake(&form, &key, true, SESSION_TTL).await; staked.map_err(down)?; Ok((form, csrf)) }
    }

    async fn device_screen(&self, target: &str, admin_origin: &str) -> Opened {
        let dp = super::OPERATOR_DEVICE_PATH;
        let Some(code) = query_value(target, "user_code")
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
        else {
            return page(200, format!(
                "<!doctype html><meta charset=utf-8><title>busbar — device sign-in</title><h1>Enter device code</h1>\
                 <form method=get action=\"{dp}\"><input name=user_code required><button type=submit>Continue</button></form>"
            ));
        };
        let norm = oauth_as::device::normalize_user_code(&code);
        let store = self.server.store();
        let grant = match store.find_device_grant_by_user_code(&norm).await {
            Ok(Some(g))
                if g.state == oauth_as::device::DeviceGrantState::Pending
                    && std::time::SystemTime::now() < g.expires_at =>
            {
                g
            }
            Ok(_) => {
                return page(
                    400,
                    "<!doctype html><meta charset=utf-8><title>busbar — device sign-in</title><h1>Invalid or expired device code</h1>\
                     <p>That device code is unknown, already used, or expired.</p>"
                        .to_owned(),
                );
            }
            Err(e) => return store_down("look up a device code", &e),
        };
        let (form, csrf) = match self
            .open_form_session(|c| format!("device:{c}:{code}"))
            .await
        {
            Ok(opened) => opened,
            Err(refused) => return refused,
        };
        let raw_scope = grant.scope.to_string();
        let html = format!(
            "<!doctype html><meta charset=utf-8><title>busbar — device sign-in</title><h1>Authorize device?</h1>\
             <p>Client: <code>{client}</code></p><p>Scope: <code>{scope}</code></p><p>Code: <code>{c}</code></p>\
             <form method=post action=\"{dp}\">\
             <input type=hidden name=user_code value=\"{c}\"><input type=hidden name=\"csrf_token\" value=\"{t}\">\
             <button type=submit name=action value=approve>Approve</button>\
             <button type=submit name=action value=deny>Deny</button></form>",
            client = Escaped(grant.client_id.as_str()),
            scope = Escaped(if raw_scope.is_empty() { "(default)" } else { &raw_scope }),
            c = Escaped(&code),
            t = Escaped(&csrf),
        );
        let mut opened = page(200, html);
        let jar = session_cookie("busbar_as_device", &form, dp, admin_origin);
        opened.fields.push(jar);
        opened
    }

    fn same_origin(head: Records<'_>, admin_origin: &str) -> bool {
        crate::header(head, "sec-fetch-site").map_or_else(
            || crate::header(head, "origin").is_some_and(|o| o.eq_ignore_ascii_case(admin_origin)),
            |s| s.eq_ignore_ascii_case("same-origin"),
        )
    }

    busbar_engine::impl_one! {
        /// Spends the form's one-time token: the page to answer with when the form is not this page's, or the store did
        /// not answer.
        async fn spend_csrf(&self, head: Records<'_>, cookie_name: &str, csrf: Option<String>, key_text: impl FnOnce(&str) -> String) -> Result<(), Opened> { let forbidden = || page(403, PAGE_FORBIDDEN.to_owned()); let down = |e: StorageError| store_down("read a form's session", &e); let store = self.server.store(); let id = cookie(head, cookie_name).ok_or_else(forbidden)?; let csrf = csrf.filter(|t| !t.is_empty()).ok_or_else(forbidden)?; let key = busbar_crypto::sha256(key_text(&csrf).as_bytes()); let subject = store.session_subject(id).await.map_err(down)?; if subject.as_deref() != Some(SUBJECT) { return Err(forbidden()); } match store.spend(id, &key).await.map_err(down)? { Some(true) => Ok(()), _ => Err(forbidden()), } }
    }

    async fn device_submit(&self, request: &Request, admin_origin: &str) -> Opened {
        let head = Records::new(&request.head);
        if !Self::same_origin(head, admin_origin) {
            return page(403, PAGE_FORBIDDEN.to_owned());
        }
        let body = String::from_utf8_lossy(&request.body);
        let val = |k: &str| pairs(&body).find(|(n, _)| n == k).map(|(_, v)| v);
        let Some(code) = val("user_code")
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty())
        else {
            return page(400, PAGE_NO_REQUEST.to_owned());
        };
        if let Err(refused) = self
            .spend_csrf(head, "busbar_as_device", val("csrf_token"), |c| {
                format!("device:{c}:{code}")
            })
            .await
        {
            return refused;
        }
        let res = match val("action").as_deref() {
            Some("approve") => self
                .server
                .approve_device(&code, SUBJECT)
                .await
                .map(|()| "<h1>Device approved</h1>"),
            Some("deny") => self
                .server
                .deny_device(&code)
                .await
                .map(|()| "<h1>Device denied</h1>"),
            _ => return page(400, PAGE_NO_REQUEST.to_owned()),
        };
        match res {
            Ok(h) => page(200, format!("<!doctype html><meta charset=utf-8>{h}")),
            Err(DeviceApprovalError::Storage(e)) => store_down("keep a device answer", &e),
            Err(_) => page(400, PAGE_NO_REQUEST.to_owned()),
        }
    }

    async fn consent_screen(&self, target: &str, admin_origin: &str) -> Opened {
        let (Some(back), Some(reference)) = (
            query_value(target, "return").filter(|t| is_local_path(t)),
            query_value(target, "ref").filter(|r| is_handle(r)),
        ) else {
            return page(400, PAGE_NO_REQUEST.to_owned());
        };
        let client_id = query_value(&back, "client_id").unwrap_or_else(|| "(unnamed)".to_owned());
        // A client named by its metadata document is held in memory only, so this node may not have it yet.
        match self.find_client(&client_id, None).await {
            Found::Known => {}
            Found::Unknown => return page(400, PAGE_NO_REQUEST.to_owned()),
            Found::Busy => return page(503, PAGE_UNRESOLVED_GRANT.to_owned()),
        }
        let store = self.server.store();
        let id = oauth_as::client::ClientId::new(client_id.as_str());
        let client = match store.get_client(&id).await {
            Ok(client) => client,
            Err(e) => return store_down("read a client", &e),
        };
        // rc1's `pending_request`: a pushed request's own scope and redirect URI (read, never spent), its revisit marked.
        // A named handle that is not this client's pending request has nothing to consent to.
        let pushed = match query_value(&back, "request_uri") {
            Some(uri) => match store.pushed(&uri).await {
                Ok(Some(p)) if p.client_id.as_str() == client_id => Some((uri, p)),
                Ok(_) => return page(400, PAGE_NO_REQUEST.to_owned()),
                Err(e) => return store_down("read a pushed request", &e),
            },
            None => None,
        };
        let (requested, named, revisit) = match pushed {
            Some((uri, p)) => {
                let shown = store.mark_pushed_shown(&uri, p.expires_at).await;
                (p.scope, p.redirect_uri, shown.unwrap_or(false))
            }
            None => {
                let named = query_value(&back, "redirect_uri");
                (query_value(&back, "scope"), named, false)
            }
        };
        let scope = match (requested, client.as_deref()) {
            (Some(raw), _) => oauth_as::scope::ScopeSet::parse(&raw)
                .ok()
                .map_or(raw, |s| s.to_string()),
            (None, Some(c)) => {
                let g = c
                    .default_scopes
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|s| c.allowed_scopes.contains(s));
                oauth_as::scope::ScopeSet::from_tokens(g)
                    .unwrap_or_default()
                    .to_string()
            }
            (None, None) => return page(503, PAGE_UNRESOLVED_GRANT.to_owned()),
        };
        let redirect = named.or_else(|| {
            client
                .as_deref()
                .and_then(|c| match c.redirect_uris.as_slice() {
                    [only] => Some(only.clone()),
                    _ => None,
                })
        });
        let app = redirect
            .as_deref()
            .map(scheme_of)
            .filter(|s| !s.eq_ignore_ascii_case("https") && !s.eq_ignore_ascii_case("http"))
            .map(|scheme| {
                format!(
                    "<p>That is not a website: the app that opens <strong>{}:</strong> links receives it.</p>",
                    Escaped(scheme)
                )
            })
            .unwrap_or_default();
        let host = redirect.map(destination);
        let (form, csrf) = match self
            .open_form_session(|c| form_key(c, &reference, &back))
            .await
        {
            Ok(opened) => opened,
            Err(refused) => return refused,
        };
        let name = client.as_deref().and_then(|c| c.name.clone());
        let html = format!(
            "<!doctype html><meta charset=utf-8><title>busbar — authorize</title><h1>Authorize this client?</h1><p>Client: <code>{client}</code></p><p>Name (self-asserted by the client, not verified): <code>{name}</code></p><p>Requesting: <code>{scope}</code></p><p>Sends the credential to: <code>{host}</code></p>{app}{revisit}<form method=post action=\"{CONSENT_PATH}\"><input type=hidden name=return value=\"{back}\"><input type=hidden name=ref value=\"{reference}\"><input type=hidden name=\"csrf_token\" value=\"{csrf}\"><button type=submit id=approve name=answer value=approve>Approve</button><button type=submit id=deny name=answer value=deny>Deny</button></form>",
            client = Escaped(&client_id),
            name = Escaped(name.as_deref().unwrap_or("(none given)")),
            scope = Escaped(if scope.is_empty() { "no scopes" } else { &scope }),
            host = Escaped(host.as_deref().unwrap_or("(unnamed)")),
            revisit = if revisit { PAGE_REVISIT } else { "" },
            back = Escaped(&back),
            reference = Escaped(&reference),
            csrf = Escaped(&csrf),
        );
        let mut opened = page(200, html);
        let jar = session_cookie(CONSENT_FORM_COOKIE, &form, CONSENT_PATH, admin_origin);
        opened.fields.push(jar);
        opened
    }

    async fn consent_submit(&self, request: &Request, admin_origin: &str) -> Opened {
        let head = Records::new(&request.head);
        if !Self::same_origin(head, admin_origin) {
            return page(403, PAGE_FORBIDDEN.to_owned());
        }
        let body = String::from_utf8_lossy(&request.body);
        let value = |name: &str| pairs(&body).find(|(k, _)| k == name).map(|(_, v)| v);
        let (Some(back), Some(reference)) = (
            value("return").filter(|t| is_local_path(t)),
            value("ref").filter(|r| is_handle(r)),
        ) else {
            return page(400, PAGE_NO_REQUEST.to_owned());
        };
        let approve = match value("answer").as_deref() {
            Some("approve") => true,
            Some("deny") => false,
            _ => return page(400, PAGE_NO_REQUEST.to_owned()),
        };
        if let Err(refused) = self
            .spend_csrf(head, CONSENT_FORM_COOKIE, value("csrf_token"), |c| {
                form_key(c, &reference, &back)
            })
            .await
        {
            return refused;
        }
        let store = self.server.store();
        let Some(handle) = new_handle() else {
            return page(503, PAGE_NO_SESSION.to_owned());
        };
        let opened = store.open_session(&reference, SUBJECT, SESSION_TTL).await;
        if let Err(e) = opened {
            return store_down("keep the operator's answer", &e);
        }
        self.sessions.open(&reference);
        if let Some(cid) = query_value(&back, "client_id") {
            let key = handled_key(&cid, &back, &handle);
            let staked = store.stake(&reference, &key, approve, SESSION_TTL).await;
            if let Err(e) = staked {
                return store_down("keep the operator's answer", &e);
            }
        }
        let sep = if back.contains('?') { '&' } else { '?' };
        let location = format!("{}{back}{sep}{HANDLE_PARAM}={handle}", self.origin);
        found(&location)
    }
}

fn session_cookie(name: &str, value: &str, path: &str, origin: &str) -> (String, Vec<u8>) {
    let tls = origin.starts_with("https://");
    let secure = if tls { "; Secure" } else { "" };
    let v = format!(
        "{name}={value}; Path={path}; HttpOnly{secure}; SameSite=Lax; Max-Age={}",
        SESSION_TTL.as_secs()
    );
    ("set-cookie".to_owned(), v.into_bytes())
}

fn form_key(csrf: &str, reference: &str, target: &str) -> String {
    format!("consent-csrf:{csrf}\u{1f}{reference}\u{1f}{target}")
}
