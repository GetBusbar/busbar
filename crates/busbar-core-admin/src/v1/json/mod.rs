// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header::CONTENT_TYPE, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{extract::Path, extract::Query, Router};
use serde::Serialize;
use serde_json::json;

use super::service::{
    build_with_group, build_with_hook, build_with_registry, build_without_group,
    build_without_hook, AdminService,
};
use crate::transport::AdminTransport;
use crate::v1::contract::taxonomy::Cond;
use crate::v1::contract::{
    AdminError, PATH_ADMIN_AUTH, PATH_CONFIG_VALIDATE, PATH_GROUPS, PATH_HOOKS,
    PATH_PLUGINS_INSPECT,
};

pub(crate) use busbar_kernel::audit_ring as audit;
use busbar_kernel::plane_driver::port_admin;
use busbar_kernel::state::AppHandle;

#[cfg(feature = "openapi-schema")]
pub(crate) const RESPONSES_KEY: &str = concat!("respon", "ses");

pub(crate) struct JsonV1;

/// The surface's routes the verb table does not name, relative to the surface prefix. With the
/// table, the named-map sections and the planes' admin routes they are every path the surface
/// serves ([`crate::transport::misses`]). The live feeds are among them: named by no verb row
/// (a stream is no operation), the root serves them on the admin listener ([`live`]).
pub(crate) const UNVERBED_PATHS: [&str; 2] = [live::AUDIT_STREAM, live::RECORDS_STREAM];

impl AdminTransport for JsonV1 {
    fn name(&self) -> &'static str {
        "json/v1"
    }

    fn version(&self) -> &'static str {
        "v1"
    }

    fn area(&self) -> &'static str {
        "admin"
    }

    fn router(&self) -> Router<Arc<AppHandle>> {
        #[cfg_attr(not(test), allow(clippy::let_and_return))]
        let router = Router::new()
            .route("/info", get(info))
            .route("/operations/{key}", get(generation::get_operation))
            .route("/kinds", get(kinds::list))
            .route("/kinds/{kind}/instances", get(kinds::instances))
            .route("/kinds/{kind}/instances/{id}", get(kinds::describe))
            .route(
                "/kinds/{kind}/instances/{id}/views/{view}",
                get(kinds::view),
            )
            .route("/whoami", get(whoami::get))
            .route(PATH_HOOKS, get(list_hooks).post(register_hook))
            .route(
                "/hooks/{name}",
                get(get_hook).put(put_hook).delete(delete_hook),
            )
            .route("/hooks/{name}/health", get(hook_health))
            .route("/hooks/{name}/settings", patch(patch_hook_settings))
            .route("/hooks/{name}/schema", get(hook_schema))
            .route("/hooks/{name}/status", get(hook_status))
            .route(
                "/hooks/{name}/attachments/{target}",
                axum::routing::put(hook_attachments::put_attachment)
                    .delete(hook_attachments::delete_attachment),
            )
            .merge(named_map::routes());

        let router = router
            .route(PATH_GROUPS, get(list_groups).post(register_group))
            .route(
                "/groups/{name}",
                get(get_group)
                    .put(put_group)
                    .patch(patch_group)
                    .delete(delete_group),
            )
            .route("/groups/{name}/usage", get(get_group_usage))
            .route(
                "/overlay/{section}",
                axum::routing::delete(reset_overlay_section),
            )
            .route("/plugins", get(list_plugins).post(install_plugin))
            .route(PATH_PLUGINS_INSPECT, post(inspect_plugin))
            .route("/plugins/reload", post(reload_plugins))
            .route("/plugins/rollback", post(rollback_plugin))
            .route("/plugins/{file}", axum::routing::delete(remove_plugin))
            .route("/plugins/{file}/schema", get(plugin_schema))
            .route("/auth", get(get_auth))
            .route(PATH_ADMIN_AUTH, get(get_admin_auth).put(put_auth))
            .route("/ledger/recovery/list", post(crate::recovery::list))
            .route("/ledger/recovery/resolve", post(crate::recovery::resolve))
            .route("/usage", get(get_usage))
            .route("/config", get(get_config))
            .route("/audit", get(get_audit))
            .route(PATH_CONFIG_VALIDATE, post(validate_config))
            .route("/config/tree", get(config_tree::get))
            .route("/config/versions", get(list_config_versions))
            .route("/config/versions/{v}", get(get_config_version))
            .route("/config/diff", get(config_diff))
            .route("/config/rollback", post(rollback_config))
            .route("/config/reload", post(reload_config))
            .route("/restart", post(restart))
            .route("/auth/cache/flush", post(flush_credential_cache))
            .route("/config/apply", post(apply_config))
            .route(
                "/config/settings",
                get(get_config_settings).put(put_config_settings),
            )
            .route("/openapi.json", get(openapi))
            .route(
                "/keys",
                post(crate::keys::create_key).get(crate::keys::list_keys),
            )
            .route(
                "/keys/{id}",
                get(crate::keys::get_key)
                    .delete(crate::keys::delete_key)
                    .patch(crate::keys::update_key),
            )
            .route("/keys/{id}/usage", get(crate::keys::key_usage))
            .route("/keys/{id}/rotate", post(crate::keys::rotate_key))
            .route("/keys/{id}/revoke", post(crate::keys::revoke_key))
            .fallback(plane_serve_or_not_found)
            .method_not_allowed_fallback(|| async { err_json(&AdminError::MethodNotAllowed) });

        let router = router.layer(axum::middleware::from_fn(generation::preconditions));

        #[cfg(test)]
        let router = router.layer(axum::middleware::from_fn(record_declared_error));

        router
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(crate::keys::KeyReplayCache::new()),
                supply_replay_cache,
            ))
            .layer(axum::middleware::from_fn(confirm_request_audit))
            .layer(axum::middleware::from_fn(never_stored))
    }
}

/// Every administrative answer, credential issuance and replay included, is private: no cache or
/// intermediary may keep it. Set once on the outermost layer so no handler can forget it.
async fn never_stored(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut response = next.run(req).await;
    response
        .headers_mut()
        .entry(axum::http::header::CACHE_CONTROL)
        .or_insert(axum::http::HeaderValue::from_static("no-store"));
    response
}

async fn confirm_request_audit(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    // The one row an authorized write records, whatever path its handler took: a handler that
    // answered before it wrote its own row (a body it could not read, a failed precondition) is
    // audited here, inside the same request scope, so the row carries its request id and key.
    let unaudited = if matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) {
        None
    } else {
        let rel = generation::rel_path(req.uri().path());
        generation::matched_row(&req, rel)
            .and_then(|row| row.audit_action)
            .map(|action| (action, rel.to_string(), generation::principal_of(&req)))
    };
    let confirmed = busbar_kernel::audit::auditlog::confirmed_request(async move {
        let response = next.run(req).await;
        if let Some((action, resource, principal)) = unaudited {
            if !busbar_kernel::audit::auditlog::request_recorded_row()
                && !generation::replayed(&response)
            {
                let outcome = if response.status().is_success() {
                    audit::OUTCOME_APPLIED
                } else {
                    audit::OUTCOME_REJECTED
                };
                audit::AUDIT.record_by(action, &resource, outcome, &principal);
            }
        }
        response
    })
    .await;
    // NO AUDIT PLACE, NOTHING PERFORMED (PERF-1-AUDIT C.2): the handler never ran.
    let (response, publication) = match confirmed {
        Ok(confirmed) => confirmed,
        Err(refused) => return audit_unavailable(refused),
    };
    if publication.is_err() {
        return err_json(&AdminError::Unavailable(
            "the administrative result's audit publication is unconfirmed; do not re-submit".into(),
        ));
    }
    response
}

/// 503 `audit_unavailable` + `Retry-After` (PERF-1-AUDIT C.2): no operator audit place was free,
/// so the request was refused before it performed anything. Safe to re-submit.
fn audit_unavailable(refused: busbar_kernel::audit::auditlog::AuditUnavailable) -> Response {
    let mut response = busbar_kernel::admin::gate::admin_error_envelope_with(
        503,
        "audit_unavailable",
        None,
        &refused.to_string(),
        &busbar_contract::json::json!({}),
    );
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(refused.retry_after_s),
    );
    response
}

/// Keep the response projection and its ETag on the same immutable generation. In particular,
/// mutation callers supply the installed snapshot, never a second load of the current handle.
async fn response_snapshot(app: Arc<busbar_kernel::state::App>) -> Arc<busbar_kernel::state::App> {
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(future) = RESPONSE_SNAPSHOT_OBSERVER.try_with(|observer| observer()) {
        future.await;
    }
    app
}

#[cfg(any(test, feature = "test-support"))]
tokio::task_local! {
    static RESPONSE_SNAPSHOT_OBSERVER: Arc<dyn Fn() -> busbar_kernel::state::ApplyFuture + Send + Sync>;
}

#[cfg(feature = "test-support")]
pub async fn with_response_snapshot_observer<F: std::future::Future>(
    observer: Arc<dyn Fn() -> busbar_kernel::state::ApplyFuture + Send + Sync>,
    future: F,
) -> F::Output {
    RESPONSE_SNAPSHOT_OBSERVER.scope(observer, future).await
}

async fn supply_replay_cache(
    State(own): State<Arc<crate::keys::KeyReplayCache>>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if req
        .extensions()
        .get::<Arc<crate::keys::KeyReplayCache>>()
        .is_none()
    {
        req.extensions_mut().insert(own);
    }
    next.run(req).await
}

#[cfg(test)]
async fn record_declared_error(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    use crate::v1::contract::taxonomy;
    let Some(method) = taxonomy::method_tag(req.method()) else {
        return next.run(req).await;
    };
    let matched = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_string());
    let resp = next.run(req).await;
    let tag = resp.extensions().get::<taxonomy::observed::Tag>().copied();
    if let (Some(path), Some(tag)) = (matched, tag) {
        let rel = path
            .strip_prefix(crate::v1::contract::ADMIN_PREFIX)
            .unwrap_or(&path);

        let declared = taxonomy::declared_errors(method, rel);
        let matched_decl = match tag.cond {
            Some(cond) => declared
                .iter()
                .any(|d| d.kind == tag.kind && d.cond == cond),
            None => declared.iter().any(|d| d.kind == tag.kind),
        };
        assert!(
            matched_decl,
            "OpenAPI UNDER-CLAIM: {} {rel} emitted {:?}/{} ({}), which contract::taxonomy::\
             declared_errors does not declare — openapi.json would omit or mis-describe the {} \
             response. Declare it (with its Cond) or stop emitting it.",
            method.as_str().to_uppercase(),
            tag.kind,
            match tag.cond {
                Some(c) => format!("{c:?}"),
                None => "<untagged>".to_string(),
            },
            tag.kind.code(),
            tag.kind.status(),
        );
    }
    resp
}

fn service(handle: &Arc<AppHandle>) -> AdminService {
    AdminService::new(handle.load())
}

pub use busbar_kernel::api::ap;

pub(crate) use busbar_kernel::config::transaction::{config_transaction, Outcome};

pub(crate) mod named_map;

async fn plane_serve_or_not_found(
    State(handle): State<Arc<AppHandle>>,
    req: axum::extract::Request,
) -> Response {
    let (parts, body) = req.into_parts();
    // A MIN-3 plane instance's ROUTE_ADMIN route: the operator chain admitted this request already.
    let app = handle.load();
    if port_admin::serves(&app.port_seats, parts.method.as_str(), parts.uri.path()) {
        let request_id = app
            .request_id_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return port_admin_response(&app.port_seats, request_id, parts, body).await;
    }
    err_json(&AdminError::not_found("resource"))
}

/// The most body bytes a plane admin request may carry.
const PLANE_ADMIN_BODY_MAX: usize = 1 << 20;

/// The answer of the MIN-3 plane instance whose admin route the request names (see `port_admin`).
async fn port_admin_response(
    seats: &[busbar_kernel::plane_driver::port::PortSeat],
    request_id: u64,
    mut parts: axum::http::request::Parts,
    body: axum::body::Body,
) -> Response {
    use busbar_kernel::limits::input_body::{gather, GatherError};
    use busbar_kernel::limits::process_admission::RequestLease;

    // The operator the admin gate admitted (it inserts `AuthPrincipal(Some(_))` on every request it
    // admits): the plane's admin route is served as this principal and its audit rows name it. A
    // request without one was not admitted by the gate and is refused, never served as anonymous.
    let Some(busbar_kernel::auth::AuthPrincipal(Some(principal))) =
        parts
            .extensions
            .remove::<busbar_kernel::auth::AuthPrincipal>()
    else {
        return err_json(&AdminError::Unauthorized);
    };

    let Some(request) = parts.extensions.get::<RequestLease>().cloned() else {
        return err_json(&AdminError::Unavailable(
            "the request has no process admission".to_owned(),
        ));
    };
    let body = match gather(body, &request, PLANE_ADMIN_BODY_MAX).await {
        Ok(body) => body,
        Err(GatherError::Capacity(_)) => {
            return err_json(&AdminError::Unavailable(
                "the process input capacity is exhausted".to_owned(),
            ));
        }
        Err(GatherError::Body(_) | GatherError::TooLarge) => {
            return err_json(&AdminError::Validation(
                "the request body is over the plane admin limit".to_owned(),
            ));
        }
    };
    let request = port_admin::AdminRequest {
        request,
        method: parts.method.as_str().to_owned(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().unwrap_or_default().to_owned(),
        // The head as it arrived: `port_admin::answer` strips every carrier the gate consumed
        // (and the credential floor) before the plane is handed any of it.
        headers: std::mem::take(&mut parts.headers),
        // Moved, not copied: the gate's hold on the caller credential has one owner, released
        // by `port_admin::answer` before the plane is entered.
        consumed: parts
            .extensions
            .remove::<busbar_kernel::auth::ConsumedCredentials>(),
        principal: busbar_kernel::auth::AuthPrincipal(Some(principal)),
        body,
        request_id,
        now_s: busbar_kernel::store::now(),
    };
    let Some((status, fields, body)) = port_admin::answer(seats, request).await else {
        return err_json(&AdminError::not_found("resource"));
    };
    plane_admin_answer(status, fields, body)
}

/// A plane admin answer as the admin response. A success (and any non-error status) passes as the
/// plane wrote it; a refusal (4xx/5xx) is core's own error envelope: status, code, reason and
/// message come from core's closed map ([`plane_refusal`]), and the plane's words ride only in
/// `details.text` (bounded, control characters stripped). The plane's head fields never ride on a
/// refusal.
pub(crate) fn plane_admin_answer(
    status: u16,
    fields: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
) -> Response {
    if (400..=599).contains(&status) {
        return plane_admin_refusal(status, &fields, &body);
    }
    let mut response = Response::new(axum::body::Body::from(body));
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    for (name, value) in fields {
        if let (Ok(name), Ok(value)) = (
            axum::http::HeaderName::from_bytes(&name),
            axum::http::HeaderValue::from_bytes(&value),
        ) {
            response.headers_mut().append(name, value);
        }
    }
    response
}

/// One row of [`plane_refusal`]: the status core answers, core's code and reason, core's message.
pub(crate) type PlaneRefusal = (u16, &'static str, Option<&'static str>, &'static str);

const PLANE_REJECTED: &str =
    "a plugin refused the request in its own words (its text is in `details`)";

/// THE CLOSED MAP of a plane's admin refusal (S-PLANE-ADMIN-TEXT point 1), core's words only. An
/// admin client acts on the status (404 gone, 409 re-read and retry, 403 this credential may not),
/// so the listed 4xx keep theirs, with core's code for that status and reason `plugin_rejected`. A
/// plane 401 or 407 is never passed: only core's gate tells an admin caller it is unauthenticated.
/// Every other 4xx is 400, 503 stays 503 `unavailable`, every other 5xx is 500 `internal`.
pub(crate) const fn plane_refusal(status: u16) -> PlaneRefusal {
    const REJECTED: Option<&str> = Some("plugin_rejected");
    match status {
        403 => (403, "forbidden", REJECTED, PLANE_REJECTED),
        404 => (404, "not_found", REJECTED, PLANE_REJECTED),
        409 => (409, "conflict", REJECTED, PLANE_REJECTED),
        412 => (412, "invalid_request", REJECTED, PLANE_REJECTED),
        413 => (413, "request_too_large", REJECTED, PLANE_REJECTED),
        415 => (415, "invalid_request", REJECTED, PLANE_REJECTED),
        422 => (422, "invalid_request", REJECTED, PLANE_REJECTED),
        429 => (429, "rate_limited", REJECTED, PLANE_REJECTED),
        503 => (
            503,
            "unavailable",
            None,
            "the plugin could not serve the request right now (its text is in `details`)",
        ),
        500..=599 => (
            500,
            "internal",
            None,
            "the plugin failed the request (its text is in `details`)",
        ),
        _ => (400, "invalid_request", REJECTED, PLANE_REJECTED),
    }
}

/// The bidirectional format characters (U+061C, U+200E/F, U+202A-202E, U+2066-2069): an operator
/// console prints `details.text`, and these reorder what it shows.
const fn is_bidi_format(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// The longest `Retry-After` core writes from a plane's value, in seconds.
const PLANE_RETRY_AFTER_MAX_S: u16 = 300;

/// The plane's `Retry-After` as core writes it: a whole number of seconds from 1 to
/// [`PLANE_RETRY_AFTER_MAX_S`], digits only, no sign, space or leading zero; anything else is none.
fn plane_retry_after(fields: &[(Vec<u8>, Vec<u8>)]) -> Option<u16> {
    let (_, value) = fields
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(b"retry-after"))?;
    let digits = value.len() <= 3 && value.first().is_some_and(|b| (b'1'..=b'9').contains(b));
    let seconds = std::str::from_utf8(value).ok()?.parse::<u16>().ok()?;
    (digits && value.iter().all(u8::is_ascii_digit) && seconds <= PLANE_RETRY_AFTER_MAX_S)
        .then_some(seconds)
}

/// The refusal envelope of a plane's 4xx/5xx admin answer. The only head field core takes from the
/// plane is the value of `Retry-After` on a 429 or 503, written by core when it is in bounds.
fn plane_admin_refusal(status: u16, fields: &[(Vec<u8>, Vec<u8>)], body: &[u8]) -> Response {
    const MAX_CHARS: usize = 512;
    let text: String = String::from_utf8_lossy(body)
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_format(*c))
        .take(MAX_CHARS)
        .collect();
    let (status, code, reason, message) = plane_refusal(status);
    let mut response = busbar_kernel::admin::gate::admin_error_envelope_with(
        status,
        code,
        reason,
        message,
        &busbar_contract::json::json!({ "text": text, "plugin_diag": null }),
    );
    if let Some(seconds) = plane_retry_after(fields).filter(|_| matches!(status, 429 | 503)) {
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from(seconds),
        );
    }
    response
}

pub(crate) fn unconfigured_plane(
    handle: &AppHandle,
    decl: Option<&busbar_kernel::plane_driver::registry::PlaneDecl>,
) -> Option<Response> {
    if decl.is_none_or(|d| handle.load().plane_configured(d)) {
        return None;
    }
    Some(untagged(err_json(&AdminError::not_found("resource"))))
}

/// Test builds drop the contract tag an unconfigured plane's not-found carries: it declares no
/// condition of its own.
#[cfg(test)]
fn untagged(mut resp: Response) -> Response {
    resp.extensions_mut()
        .remove::<crate::v1::contract::taxonomy::observed::Tag>();
    resp
}

/// Production envelopes carry no test tag.
#[cfg(not(test))]
fn untagged(resp: Response) -> Response {
    resp
}

mod envelope;
pub use envelope::{err_json, err_json_cond, ok_exact_json, ok_json};

fn respond<T: Serialize>(status: StatusCode, result: Result<T, AdminError>) -> Response {
    match result {
        Ok(view) => ok_json(status, &view),
        Err(e) => err_json(&e),
    }
}

/// [`respond`] through [`ok_exact_json`], for a view that carries a `busbar_contract::json::Value`.
fn respond_exact<T: Serialize>(status: StatusCode, result: Result<T, AdminError>) -> Response {
    match result {
        Ok(view) => ok_exact_json(status, &view),
        Err(e) => err_json(&e),
    }
}

fn base_owned(kind: &str, name: &str) -> AdminError {
    AdminError::Conflict(format!(
        "{kind} `{name}` is defined in the base config file; edit config.yaml (the API cannot \
         silently shadow operator file config)"
    ))
    .declared(Cond::BaseDefined)
}

fn json_body<T: serde::de::DeserializeOwned>(body: &[u8], what: &str) -> Result<T, Box<Response>> {
    serde_json::from_slice(body).map_err(|e| {
        Box::new(err_json(&AdminError::Validation(format!(
            "malformed {what} body: {}",
            describe_body_error(&e)
        ))))
    })
}

/// What replaces a value excerpt serde quoted from the request body.
const VALUES_NOT_ECHOED: &str = "(values not echoed)";
/// What replaces a caller-typed key name longer than [`ECHOED_NAME_MAX`].
const NAME_NOT_ECHOED: &str = "(name over 64 bytes, not echoed)";
/// The longest caller-typed key name a refusal echoes, in bytes.
const ECHOED_NAME_MAX: usize = 64;

/// `Unexpected` renderings that carry no value and are kept verbatim.
const VALUE_FREE_UNEXPECTED: &[&str] = &[
    "sequence",
    "map",
    "unit value",
    "null",
    "Option value",
    "newtype struct",
    "enum",
    "unit variant",
    "newtype variant",
    "tuple variant",
    "struct variant",
    "byte array",
];

/// `Unexpected` renderings that carry a value after their kind word; only the kind word is kept.
const VALUE_KINDS: &[&str] = &[
    "string",
    "integer",
    "floating point",
    "boolean",
    "character",
];

/// Renders a body decode error for an admin refusal: serde's structure (missing/unknown/duplicate
/// field, expected type or list, line and column) is kept; value excerpts serde quotes from the
/// input are replaced with `(values not echoed)`, at the head or behind an authored `<path>: `
/// prefix. Caller-typed key names over 64 bytes are not echoed. Authored custom text passes as
/// written.
pub(super) fn describe_body_error(e: &serde_json::Error) -> String {
    let text = e.to_string();
    if e.classify() != serde_json::error::Category::Data {
        // Syntax and EOF messages are fixed strings with a position; none quotes input.
        return text;
    }
    let suffix = if e.line() != 0 {
        format!(" at line {} column {}", e.line(), e.column())
    } else {
        String::new()
    };
    let message = text.strip_suffix(suffix.as_str()).unwrap_or(&text);
    let mut out = render_data_message(message);
    if message.len() != text.len() {
        out.push_str(&suffix);
    }
    out
}

/// Renders a `Data` message without its position suffix (see [`describe_body_error`]).
fn render_data_message(message: &str) -> String {
    if let Some(head) = render_key_name_head(message) {
        return head;
    }
    // Every segment start: offset 0, or the byte after an authored `": "`.
    let starts = std::iter::once(0).chain(message.match_indices(": ").map(|(i, _)| i + 2));
    for start in starts {
        if let Some(rendered) = render_value_form(&message[start..]) {
            return format!("{}{rendered}", &message[..start]);
        }
    }
    // `missing field`, `invalid length` and authored custom text are kept verbatim.
    message.to_string()
}

/// The key-name forms, recognised only at the head: a caller-typed key name is echoed only when it
/// is at most [`ECHOED_NAME_MAX`] bytes. `None` when the head is not one of these forms.
fn render_key_name_head(message: &str) -> Option<String> {
    let capped = |name: &str, quoted: String| {
        if name.len() <= ECHOED_NAME_MAX {
            quoted
        } else {
            NAME_NOT_ECHOED.to_string()
        }
    };
    if let Some(rest) = message.strip_prefix("unknown field `") {
        let split = rest
            .strip_suffix("`, there are no fields")
            .map(|name| name.len())
            .or_else(|| rest.rfind("`, expected "))?;
        let (name, tail) = rest.split_at(split);
        let tail = &tail[1..];
        return Some(format!(
            "unknown field {}{tail}",
            capped(name, format!("`{name}`"))
        ));
    }
    if let Some(name) = message
        .strip_prefix("duplicate field `")
        .and_then(|rest| rest.strip_suffix('`'))
    {
        return Some(format!(
            "duplicate field {}",
            capped(name, format!("`{name}`"))
        ));
    }
    if let Some(name) = message
        .strip_prefix("duplicate entry with key \"")
        .and_then(|rest| rest.strip_suffix('"'))
    {
        return Some(format!(
            "duplicate entry with key {}",
            capped(name, format!("\"{name}\""))
        ));
    }
    None
}

/// The value-bearing forms, recognised at any segment start. `None` when `segment` does not start
/// with one of them.
fn render_value_form(segment: &str) -> Option<String> {
    for marker in ["invalid type: ", "invalid value: "] {
        if let Some(rest) = segment.strip_prefix(marker) {
            let Some(split) = rest.rfind(", expected ") else {
                return Some(format!("{marker}{VALUES_NOT_ECHOED}"));
            };
            let (unexpected, tail) = rest.split_at(split);
            return Some(format!("{marker}{}{tail}", render_unexpected(unexpected)));
        }
    }
    if let Some(rest) = segment.strip_prefix("unknown variant ") {
        let split = [
            rest.rfind("`, expected "),
            rest.rfind("`, there are no variants"),
        ]
        .into_iter()
        .flatten()
        .max();
        let Some(split) = split else {
            return Some(format!("unknown variant {VALUES_NOT_ECHOED}"));
        };
        let tail = &rest[split + 1..];
        return Some(format!("unknown variant {VALUES_NOT_ECHOED}{tail}"));
    }
    None
}

/// Renders serde's `Unexpected` text: value-free kinds verbatim, value kinds as the kind word only,
/// anything else fully redacted.
fn render_unexpected(unexpected: &str) -> String {
    if VALUE_FREE_UNEXPECTED.contains(&unexpected) {
        return unexpected.to_string();
    }
    for kind in VALUE_KINDS {
        if unexpected
            .strip_prefix(kind)
            .is_some_and(|rest| rest.starts_with(' '))
        {
            return format!("{kind} {VALUES_NOT_ECHOED}");
        }
    }
    VALUES_NOT_ECHOED.to_string()
}

#[allow(clippy::result_large_err)]
fn if_match_version(headers: &axum::http::HeaderMap) -> Result<Option<u64>, Response> {
    let Some(raw) = headers.get(axum::http::header::IF_MATCH) else {
        return Ok(None);
    };
    let s = raw.to_str().unwrap_or("").trim();
    if s == "*" {
        return Ok(None);
    }
    let bare = s.strip_prefix("W/").unwrap_or(s);
    let bare = bare.trim_matches('"');
    bare.parse::<u64>().map(Some).map_err(|_| {
        err_json_cond(
            &AdminError::Validation(MALFORMED_CONFIG_IF_MATCH.into()),
            Cond::MalformedIfMatch,
        )
    })
}

/// The refusal text of a malformed config-plane `If-Match`: it names the form every config write
/// takes, the generation ETag.
const MALFORMED_CONFIG_IF_MATCH: &str = "malformed If-Match: expected the quoted config ETag \
     \"<deployment_id>.<config_generation>\" from a config read or write, or *";

/// `POST /restart`'s `If-Match`. The config-plane ETag every config write takes is accepted, and
/// so is the bare quoted `config_version` the route took first, so no current client breaks.
#[derive(Debug, PartialEq, Eq)]
enum RestartIfMatch {
    /// `"<deployment_id>.<config_generation>"`, as sent: compared to the live config ETag.
    Generation(String),
    /// A bare quoted `config_version` (`"7"`): compared to the process's `config_version`.
    Version(u64),
}

impl RestartIfMatch {
    /// `None` (no guard) when absent or `*`; a malformed value is the 400 every config write gives.
    fn read(headers: &axum::http::HeaderMap) -> Result<Option<Self>, Box<Response>> {
        let Some(raw) = headers.get(axum::http::header::IF_MATCH) else {
            return Ok(None);
        };
        let value = raw.to_str().unwrap_or("").trim();
        if value == "*" {
            return Ok(None);
        }
        let tag = value.strip_prefix("W/").unwrap_or(value);
        match tag
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
        {
            Some(inner) if !inner.is_empty() => Ok(Some(match inner.parse::<u64>() {
                Ok(version) => Self::Version(version),
                Err(_) => Self::Generation(tag.to_string()),
            })),
            _ => Err(Box::new(err_json_cond(
                &AdminError::Validation(
                    "malformed If-Match: expected the quoted config ETag \
                     \"<deployment_id>.<config_generation>\" from a config read or write (a \
                     quoted config_version is still accepted), or *"
                        .into(),
                ),
                Cond::MalformedIfMatch,
            ))),
        }
    }

    /// The 409 when the guard no longer matches `app`, the configuration the restart is admitted
    /// against.
    fn stale(&self, app: &busbar_kernel::state::App) -> Option<AdminError> {
        match self {
            Self::Version(version) => stale_if_match(Some(*version), app.config_version),
            Self::Generation(tag) => {
                let current = generation::config_etag(app);
                (*tag != current).then(|| {
                    AdminError::VersionConflict(format!(
                        "If-Match {tag} is stale (current is {current})"
                    ))
                })
            }
        }
    }
}

fn stale_if_match(expected: Option<u64>, current: u64) -> Option<AdminError> {
    match expected {
        Some(v) if v != current => Some(AdminError::VersionConflict(format!(
            "If-Match version {v} is stale (current is {current})"
        ))),
        _ => None,
    }
}

fn with_config_etag(mut resp: Response, version: u64) -> Response {
    if let Ok(v) = axum::http::HeaderValue::from_str(&format!("\"{version}\"")) {
        resp.headers_mut().insert(axum::http::header::ETAG, v);
    }
    resp
}

mod config_document;
#[cfg(feature = "openapi-schema")]
mod config_forms;
mod config_tree;
#[cfg(feature = "openapi-schema")]
mod contract_metadata;
pub mod cursor;
#[cfg(feature = "openapi-schema")]
mod evolution;
pub(crate) mod generation;
mod hook_attachments;
mod instance_settings;
pub(crate) mod kinds;
pub mod live;
pub mod trust_inventory;
mod views;
pub(crate) use hook_attachments::attachments_of;
mod handlers;
pub(crate) mod metrics;
#[cfg(feature = "openapi-schema")]
mod replay_metadata;
mod settings_edit;
mod whoami;
pub(crate) use handlers::*;
pub(crate) use whoami::who_of as whoami_of;

mod kernel_verbs;

#[must_use]
pub fn openapi_document() -> String {
    handlers::openapi_json()
}

#[cfg(test)]
#[path = "tests/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/envelope_reasons.rs"]
mod envelope_reasons;

#[cfg(all(test, feature = "openapi-schema"))]
#[path = "tests/spec_truth.rs"]
mod spec_truth;

#[cfg(test)]
#[path = "tests/operator_file_policy_tests.rs"]
mod operator_file_policy_tests;

#[cfg(test)]
#[path = "tests/hook_attachment_tests.rs"]
mod hook_attachment_tests;

#[cfg(feature = "test-support")]
pub use handlers::credential_flush_response_for_test;

#[cfg(test)]
#[path = "tests/admin_grant_tests.rs"]
mod admin_grant_tests;

#[cfg(test)]
#[path = "tests/audit_feed_tests.rs"]
mod audit_feed_tests;
