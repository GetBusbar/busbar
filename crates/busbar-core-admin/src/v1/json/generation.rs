// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 6: GET validators, `If-Match` against the durable config generation,
//! `Idempotency-Key` on mutations, and `GET /operations/{key}`.
//!
//! The [`preconditions`] layer uses `"<deployment_id>.<config_generation>"` for config resources.
//! For a successful non-config GET, it preserves an existing ETag and passes event streams
//! through. Otherwise it adds a weak digest ETag and returns 304 when `If-None-Match` matches.
//! For mutations it handles itself, the layer retains the exact intent in the Store before
//! running the handler. A completed answer can replay, and an unknown effect remains held.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Extension;

use busbar_kernel::admin::gate;
use busbar_kernel::state::{App, AppHandle};

use super::{err_json, err_json_cond};
use crate::idempotency::durable::{self, Claim, Looked, Refused, Settled};
use crate::v1::contract::taxonomy::Cond;
use crate::v1::contract::AdminError;

/// The deployment segment of a config ETag before boot has published an identity (no Store).
const NO_DEPLOYMENT: &str = "dep_00000000000000000000000000000000";
/// The most body bytes the layer buffers, request or response.
const BODY_CAP: usize = 16 * 1024 * 1024;
const REPLAYED: &str = "idempotent-replayed";
// Both Answer layouts and the intent bind the same versioned, length-framed fingerprint.
const LEGACY_ANSWER_LAYOUT: u8 = 2;
const ANSWER_LAYOUT: u8 = 4;
const INTENT_LAYOUT: u8 = 3;

/// Original wire fields, before the shared generation check translates the value for handlers.
/// Keeping every field prevents a strict consumer from accepting a collapsed duplicate header.
#[derive(Clone)]
pub(crate) struct OriginalConfigPrecondition {
    count: usize,
    first: Option<HeaderValue>,
}

impl OriginalConfigPrecondition {
    fn capture(headers: &axum::http::HeaderMap) -> Self {
        let values = headers.get_all(header::IF_MATCH);
        Self {
            count: values.iter().count(),
            first: values.iter().next().cloned(),
        }
    }

    pub(crate) fn require_strong(&self) -> Result<&HeaderValue, Box<Response>> {
        if self.count == 0 {
            return Err(Box::new(refusal(
                428,
                "precondition_required",
                "if_match_required",
                "this write needs one strong If-Match config ETag",
            )));
        }
        if let Some(value) = self.first.as_ref().filter(|_| self.count == 1) {
            let bytes = value.as_bytes();
            if bytes.len() >= 2
                && bytes[0] == b'"'
                && bytes[bytes.len() - 1] == b'"'
                && bytes[1..bytes.len() - 1]
                    .iter()
                    .all(|b| *b == b'!' || (b'#'..=b'~').contains(b) || *b >= 0x80)
            {
                return Ok(value);
            }
        }
        Err(Box::new(err_json_cond(
            &AdminError::Validation("expected exactly one strong If-Match config ETag".into()),
            Cond::MalformedIfMatch,
        )))
    }
}

/// Frozen under the config transaction's guard, alongside the response readback. A later
/// publication must neither replace this tag nor change the generation retained for replay.
#[derive(Clone)]
pub(crate) struct ConfigResponseEtag {
    generation: u64,
    value: HeaderValue,
}

impl ConfigResponseEtag {
    pub(crate) fn capture(app: &App) -> Self {
        let generation = app
            .config_generation
            .load(std::sync::atomic::Ordering::Acquire);
        Self {
            generation,
            value: HeaderValue::from_str(&etag_at(generation)).expect("config ETag is ASCII"),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn attach(self, mut response: Response) -> Response {
        response
            .headers_mut()
            .insert(header::ETAG, self.value.clone());
        response.extensions_mut().insert(self);
        response
    }
}

/// The strong, shared ETag of every config resource: `"<deployment_id>.<config_generation>"`.
pub(crate) fn config_etag(app: &App) -> String {
    etag_at(
        app.config_generation
            .load(std::sync::atomic::Ordering::Acquire),
    )
}

fn etag_at(generation: u64) -> String {
    let deployment = busbar_kernel::persistence::boot_identity::live().map_or_else(
        || NO_DEPLOYMENT.to_string(),
        |l| l.deployment_id().to_string(),
    );
    format!("\"{deployment}.{generation}\"")
}

pub(super) fn rel_path(path: &str) -> &str {
    path.strip_prefix(crate::v1::contract::ADMIN_PREFIX)
        .unwrap_or(path)
}

fn under(rel: &str, root: &str) -> bool {
    rel == root
        || rel
            .strip_prefix(root)
            .is_some_and(|tail| tail.starts_with('/'))
}

/// Groups, hooks, named maps, `/admin-auth` and `/config*`: the resources the generation versions.
fn config_resource(rel: &str) -> bool {
    under(rel, "/config")
        || under(rel, crate::v1::contract::PATH_HOOKS)
        || under(rel, crate::v1::contract::PATH_GROUPS)
        || under(rel, "/overlay")
        || under(rel, gate::PATH_ADMIN_AUTH)
        || busbar_kernel::config::named_map::NamedMapSection::sections()
            .iter()
            .any(|section| under(rel, section.path_root().as_ref()))
}

/// An admin read whose body includes live data beyond the installed config generation.
fn live_read(rel: &str, uri: &axum::http::Uri) -> bool {
    let include = match rel {
        "/hooks" => "status",
        "/groups" => "usage",
        _ => {
            let mut path = rel.split('/');
            return matches!(
                (path.next(), path.next(), path.next(), path.next(), path.next()),
                (Some(""), Some("hooks"), Some(name), Some("status"), None)
                    | (Some(""), Some("groups"), Some(name), Some("usage"), None)
                    if !name.is_empty()
            );
        }
    };
    uri.query().is_some()
        && Query::<HashMap<String, String>>::try_from_uri(uri).is_ok_and(|Query(query)| {
            query
                .get("include")
                .is_some_and(|items| items.split(',').any(|item| item == include))
        })
}

/// A guarded mutation: the config writes that take `If-Match`.
fn guarded(method: &Method, rel: &str) -> bool {
    config_resource(rel)
        && (matches!(*method, Method::PUT | Method::PATCH | Method::DELETE)
            || (*method == Method::POST && matches!(rel, "/config/apply" | "/config/rollback")))
}

fn refusal(status: u16, code: &str, reason: &str, message: &str) -> Response {
    gate::admin_error_envelope_with(
        status,
        code,
        Some(reason),
        message,
        &busbar_contract::json::json!({}),
    )
}

/// A DELETE of a hook the base config file owns is refused with a terminal `conflict` whatever the
/// `If-Match` says: no fresher ETag makes it deletable, so the retryable stale-ETag answer must not
/// outrank it. The handler judges the ownership first and the version after.
fn base_owned_hook_delete(method: &Method, rel: &str, app: &App) -> bool {
    *method == Method::DELETE
        && rel
            .strip_prefix(crate::v1::contract::PATH_HOOKS)
            .and_then(|tail| tail.strip_prefix('/'))
            .is_some_and(|name| app.base_hook_names.contains(name))
}

/// Compares `If-Match` to the config generation. A match is rewritten to the process-local
/// `config_version` the handlers still compare, so their own check cannot fail on the same read.
fn check_if_match(req: &mut Request, app: &App, rel: &str) -> Result<(), Box<Response>> {
    let Some(raw) = req.headers().get(header::IF_MATCH) else {
        if app.require_if_match && guarded(req.method(), rel) {
            return Err(Box::new(refusal(
                428,
                "precondition_required",
                "if_match_required",
                "this write needs an `If-Match` header carrying the ETag of the resource it changes",
            )));
        }
        return Ok(());
    };
    let value = raw.to_str().unwrap_or("").trim();
    if value == "*" {
        busbar_kernel::audit::auditlog::note_unconditional();
        return Ok(());
    }
    let bare = value.strip_prefix("W/").unwrap_or(value);
    let quoted = bare.len() >= 2 && bare.starts_with('"') && bare.ends_with('"');
    if !quoted {
        return Err(Box::new(err_json_cond(
            &AdminError::Validation(
                "malformed If-Match: expected the quoted config ETag or *".into(),
            ),
            Cond::MalformedIfMatch,
        )));
    }
    let current = config_etag(app);
    if bare != current {
        if base_owned_hook_delete(req.method(), rel, app) {
            return Ok(());
        }
        return Err(Box::new(err_json_cond(
            &AdminError::VersionConflict(format!(
                "If-Match {bare} is stale (current is {current})"
            )),
            Cond::StaleIfMatch,
        )));
    }
    use std::io::Write;
    let mut formatted = [0u8; 22];
    let mut remaining = formatted.as_mut_slice();
    write!(remaining, "\"{}\"", app.config_version)
        .map_err(|_| Box::new(err_json(&AdminError::Internal)))?;
    let written = 22 - remaining.len();
    busbar_kernel::inbound::http_projection::replace_if_match(req, &formatted[..written])
        .map_err(|error| Box::new(error.into_response()))?;
    Ok(())
}

fn check_new_dispatch(
    req: &mut Request,
    app: &App,
    rel: &str,
    strong_required: bool,
) -> Result<(), Box<Response>> {
    if strong_required {
        let original = req
            .extensions()
            .get::<OriginalConfigPrecondition>()
            .ok_or_else(|| Box::new(err_json(&AdminError::Internal)))?;
        original.require_strong()?;
    }
    check_if_match(req, app, rel)
}

fn if_none_match(value: Option<&HeaderValue>, etag: &str) -> bool {
    fn weak(value: &str) -> &str {
        let value = value.trim();
        value.strip_prefix("W/").unwrap_or(value)
    }
    value.and_then(|v| v.to_str().ok()).is_some_and(|v| {
        let ours = weak(etag);
        v.trim() == "*" || v.split(',').any(|candidate| weak(candidate) == ours)
    })
}

fn not_modified(etag: &str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    if let Ok(value) = HeaderValue::from_str(etag) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

/// The router layer: preconditions before the handler, ETags and idempotency around it.
pub(crate) async fn preconditions(mut req: Request, next: Next) -> Response {
    let Some(handle) = req.extensions().get::<Arc<AppHandle>>().cloned() else {
        return next.run(req).await;
    };
    let app = handle.load();
    let rel = rel_path(req.uri().path()).to_string();
    let method = req.method().clone();
    let is_read = matches!(method, Method::GET | Method::HEAD);
    let config = config_resource(&rel);
    let generation_etag = config && (!is_read || !live_read(&rel, req.uri()));

    if config && !is_read {
        let original = OriginalConfigPrecondition::capture(req.headers());
        req.extensions_mut().insert(original);
    }
    if !is_read {
        use busbar_kernel::audit::auditlog::{note_config_generation_of, note_idempotency_key};
        if let Some(key) = req
            .headers()
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
        {
            note_idempotency_key(key);
        }
        if config {
            note_config_generation_of(handle.clone());
        }
    }
    // The router's one `Idempotency-Key` rule (`verb::layer_replays`), the rule the OpenAPI
    // document declares the header from.
    let key = req
        .headers()
        .get("idempotency-key")
        .map(|v| v.to_str().unwrap_or("").to_string());
    if let Some(key) = key {
        if crate::verb::layer_replays(method.as_str(), matched_row(&req, &rel)) {
            return idempotent(req, next, &app, &handle, key).await;
        }
    }
    if config && !is_read {
        if let Err(response) = check_if_match(&mut req, &app, &rel) {
            return *response;
        }
    }
    if generation_etag && is_read {
        let etag = config_etag(&app);
        if if_none_match(req.headers().get(header::IF_NONE_MATCH), &etag) {
            return not_modified(&etag);
        }
    }
    let request_if_none = req.headers().get(header::IF_NONE_MATCH).cloned();
    let mut response = next.run(req).await;
    if method != Method::GET || !response.status().is_success() {
        if generation_etag && response.status().is_success() {
            restamp(&mut response, &handle);
        }
        return response;
    }
    if generation_etag {
        restamp(&mut response, &handle);
        return response;
    }
    if response.headers().contains_key(header::ETAG)
        || response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"text/event-stream"))
    {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, BODY_CAP).await else {
        return gate::admin_error_envelope(500, "internal", "response could not be read");
    };
    let digest = busbar_contract::redacted::sha256_hex(&bytes);
    let etag = format!("W/\"{}\"", &digest[..32]);
    if let Ok(value) = HeaderValue::from_str(&etag) {
        parts.headers.insert(header::ETAG, value);
    }
    if if_none_match(request_if_none.as_ref(), &etag) {
        return not_modified(&etag);
    }
    Response::from_parts(parts, Body::from(bytes))
}

/// Preserve a transaction-frozen tag. Legacy handlers still receive the existing live-generation
/// stamp; a producer needing snapshot-bound readback must attach ConfigResponseEtag under its lock.
fn restamp(response: &mut Response, handle: &Arc<AppHandle>) {
    let frozen = response
        .extensions()
        .get::<ConfigResponseEtag>()
        .cloned()
        .unwrap_or_else(|| ConfigResponseEtag::capture(&handle.load()));
    response
        .headers_mut()
        .insert(header::ETAG, frozen.value.clone());
    // Even a legacy live stamp must keep the same generation if collecting its response body
    // yields to a later publication before the idempotency answer is encoded.
    response.extensions_mut().insert(frozen);
}

/// THE ONE `Idempotency-Key` predicate (TRUST-ADMIN-PRODUCER-DESIGN r3 condition B-C4): 1..=128 of
/// `A-Z a-z 0-9 . _ : -`. The root replay wrapper applies this same rule.
pub fn valid_idempotency_key(key: &str) -> bool {
    (1..=128).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// The `Idempotency-Key` a mutation was sent with: the key its `GET /operations/{key}` record is
/// kept under, echoed as `operation_key` by a verb whose completion comes after its reply.
pub(crate) fn operation_key(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|key| valid_idempotency_key(key))
        .map(str::to_string)
}

/// This process's incarnation, the one `GET /info` names.
pub(crate) fn live_incarnation() -> Option<&'static str> {
    busbar_kernel::snapshot::process_generation().map(|(nonce, _)| nonce)
}

/// The verb-table row of the route `req` matched (its template, else the path `rel` itself).
pub(super) fn matched_row(req: &Request, rel: &str) -> Option<&'static crate::verb::VerbRow> {
    let template = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or(rel_path(rel), |m| rel_path(m.as_str()));
    let full = format!("{}{template}", crate::v1::contract::ADMIN_PREFIX);
    crate::verb::verb_for(req.method().as_str(), &full).and_then(crate::verb::row_of)
}

/// A request the idempotency layer answered from its retained result: the original request
/// performed (and audited) the operation; the replay performs nothing. A self-idempotent verb
/// (mint, rotate) replays from its own slot and marks the answer itself.
pub(super) fn replayed(response: &Response) -> bool {
    response.headers().contains_key(REPLAYED)
        || response
            .extensions()
            .get::<crate::keys::ReplayedKeyAnswer>()
            .is_some()
}

fn self_idempotent(req: &Request, rel: &str) -> bool {
    matched_row(req, rel).is_some_and(|row| row.self_idempotent)
}

fn operation_store(app: &App) -> Option<busbar_kernel::persistence::scoped::ScopedStore> {
    let core = app.governance.as_ref()?.core_store_handle().ok()?;
    durable::scoped_store(core).ok()
}

/// The id of the operation `principal`'s request with `Idempotency-Key` `key` creates: served by
/// `GET /operations/{key}` and sealed on the request's audit rows.
fn operation_id(principal: &str, key: &str) -> String {
    format!(
        "op_{}",
        &busbar_contract::redacted::sha256_hex(format!("{principal}\0{key}").as_bytes())[..32]
    )
}

pub(super) fn principal_of(req: &Request) -> String {
    req.extensions()
        .get::<busbar_kernel::auth::AuthPrincipal>()
        .map_or_else(|| "anonymous".to_string(), |p| p.actor_id().to_string())
}

async fn idempotent(
    req: Request,
    next: Next,
    app: &Arc<App>,
    handle: &Arc<AppHandle>,
    key: String,
) -> Response {
    let rel = rel_path(req.uri().path()).to_string();
    if self_idempotent(&req, &rel) {
        return next.run(req).await;
    }
    if !valid_idempotency_key(&key) {
        return refusal(
            400,
            "invalid_request",
            "invalid_request",
            "Idempotency-Key must be 1 to 128 characters of A-Z a-z 0-9 . _ : -",
        );
    }
    let Some(store) = operation_store(app) else {
        return refusal(
            503,
            "unavailable",
            "service_unavailable",
            "an Idempotency-Key needs the Store, which is unavailable; nothing was done",
        );
    };
    let principal = principal_of(&req);
    let operation = operation_id(&principal, &key);
    let (parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, BODY_CAP).await else {
        return gate::admin_error_envelope(
            413,
            busbar_contract::protocol::ERR_TYPE_REQUEST_TOO_LARGE,
            "admin request body exceeds the configured limit",
        );
    };
    let mut framed = Vec::with_capacity(bytes.len() + 96);
    framed.extend_from_slice(b"busbar.admin.request.v2\0");
    // Bind component boundaries as well as their bytes: moving a byte between the query and
    // body must never turn a different request into a replay of the original operation.
    for component in [
        parts.method.as_str().as_bytes(),
        parts.uri.path().as_bytes(),
        parts.uri.query().unwrap_or("").as_bytes(),
        bytes.as_ref(),
    ] {
        framed.extend_from_slice(
            &u64::try_from(component.len())
                .expect("request component length fits u64")
                .to_be_bytes(),
        );
        framed.extend_from_slice(component);
    }
    let fingerprint = busbar_contract::digest::sha256(&framed);
    // The replay window is the store's clock, shared by every node (DES-345 §1), never this node's.
    let now = match durable::store_now(&store).await {
        Ok(now) => now,
        Err(why) => {
            tracing::warn!(error = ?why, "idempotency claim failed; nothing was done");
            return refusal(
                503,
                "unavailable",
                "service_unavailable",
                "the Store could not record this Idempotency-Key; nothing was done",
            );
        }
    };
    let claim_key = (principal, format!("op:{key}"));
    // Replay is not a new mutation: its original precondition can be stale precisely because
    // the retained mutation succeeded. Keep replay and exclusion in the one held-claim engine.
    let claim = match durable::claim_held(&store, &claim_key, now).await {
        Err(Refused::Answer(answer)) => return replay(&answer, &fingerprint),
        Err(Refused::Retained(receipt)) => return retained(&receipt, &fingerprint),
        Err(Refused::InFlight | Refused::Applied(_)) => return in_flight(),
        Err(Refused::Unavailable(why)) => {
            tracing::warn!(error = %why, "idempotency claim failed; nothing was done");
            return refusal(
                503,
                "unavailable",
                "service_unavailable",
                "the Store could not record this Idempotency-Key; nothing was done",
            );
        }
        Ok(claim) => claim,
    };
    // The typed settings mode strengthens only NEW dispatch. An identical retained reply
    // above uses the original request fingerprint and performs no new mutation.
    let strong_required = parts.method == Method::PUT
        && rel == "/config/settings"
        && super::instance_settings::is_request(&bytes);
    let mut req = Request::from_parts(parts, Body::from(bytes));
    if config_resource(&rel) {
        if let Err(response) = check_new_dispatch(&mut req, app, &rel, strong_required) {
            // This is the only release here: no handler or intent has been dispatched.
            // A failed acknowledgement cannot turn this refusal into an execution.
            settle(&store, &claim, &Settled::Released).await;
            return *response;
        }
    }
    let generation = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    let intent = Settled::Retained(encode_intent(now, generation, &fingerprint));
    if let Err(why) = durable::settle(&store, &claim, now, &intent).await {
        tracing::warn!(error = %why, "admin intent was not confirmed; nothing was dispatched");
        return refusal(
            503,
            "unavailable",
            "service_unavailable",
            "the Store could not retain this operation's intent; nothing was dispatched",
        );
    }
    busbar_kernel::audit::auditlog::note_operation_id(&operation);
    let mut response = next.run(req).await;
    if config_resource(&rel) && response.status().is_success() {
        restamp(&mut response, handle);
    }
    let (rparts, rbody) = response.into_parts();
    let Ok(rbytes) = axum::body::to_bytes(rbody, BODY_CAP).await else {
        // The handler may have committed. Keep its acknowledged intent and permanent
        // exclusion; failure to collect a reply cannot authorize another execution.
        return gate::admin_error_envelope(500, "internal", "response could not be read");
    };
    let status = rparts.status;
    // Dispatch may have committed an effect even when its public reply is 5xx or 429.
    // A response status cannot authorize another execution of the same action.
    let generation = rparts.extensions.get::<ConfigResponseEtag>().map_or_else(
        || {
            app.config_generation
                .load(std::sync::atomic::Ordering::Acquire)
        },
        ConfigResponseEtag::generation,
    );
    let answer = encode_answer(
        status.as_u16(),
        now,
        generation,
        &fingerprint,
        &rparts.headers,
        &rbytes,
    );
    if let Some(answer) = answer {
        settle(&store, &claim, &Settled::Answer(answer)).await;
    } else {
        // Never truncate a reply header or release a possibly committed operation.
        tracing::warn!("admin reply headers exceeded the retained layout; intent remains held");
    }
    Response::from_parts(rparts, Body::from(rbytes))
}

async fn settle(
    store: &busbar_kernel::persistence::scoped::ScopedStore,
    claim: &Claim,
    settled: &Settled,
) {
    let outcome = match durable::store_now(store).await {
        Ok(now) => durable::settle(store, claim, now, settled).await,
        Err(why) => Err(format!("{why:?}")),
    };
    if let Err(why) = outcome {
        tracing::warn!(error = %why, "the Store did not confirm an Idempotency-Key's outcome; its held exclusion continues to prevent retries");
    }
}

fn mismatch() -> Response {
    refusal(
        409,
        "conflict",
        "idempotency_mismatch",
        "Idempotency-Key is bound to different request bytes",
    )
}

fn retained(receipt: &[u8], fingerprint: &[u8; 32]) -> Response {
    let Some(intent) = decode_intent(receipt) else {
        return unreadable_replay();
    };
    if intent.fingerprint == fingerprint.as_slice() {
        in_flight()
    } else {
        mismatch()
    }
}

fn in_flight() -> Response {
    let mut response = refusal(
        409,
        "conflict",
        "idempotency_in_flight",
        "a request with this Idempotency-Key is already in flight",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

fn unreadable_replay() -> Response {
    refusal(
        503,
        "unavailable",
        "service_unavailable",
        "the retained operation has an unsupported or unreadable binding; nothing was dispatched",
    )
}

struct Intent<'a> {
    received_at: u64,
    generation: u64,
    fingerprint: &'a [u8],
}

fn encode_intent(received_at: u64, generation: u64, fingerprint: &[u8; 32]) -> Vec<u8> {
    let mut bytes = vec![INTENT_LAYOUT];
    bytes.extend_from_slice(&received_at.to_be_bytes());
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(fingerprint);
    bytes
}

fn decode_intent(bytes: &[u8]) -> Option<Intent<'_>> {
    if bytes.len() != 49 || bytes[0] != INTENT_LAYOUT {
        return None;
    }
    Some(Intent {
        received_at: u64::from_be_bytes(bytes[1..9].try_into().ok()?),
        generation: u64::from_be_bytes(bytes[9..17].try_into().ok()?),
        fingerprint: &bytes[17..],
    })
}

/// A settled answer: layout, status, received_at, generation, request digest, exact optional
/// Content-Type and ETag fields, body. Layout 2 remains readable without inventing its lost ETag.
fn encode_answer(
    status: u16,
    received_at: u64,
    generation: u64,
    fingerprint: &[u8; 32],
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Option<Vec<u8>> {
    let mut out = vec![ANSWER_LAYOUT];
    out.extend_from_slice(&status.to_be_bytes());
    out.extend_from_slice(&received_at.to_be_bytes());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(fingerprint);
    for name in [header::CONTENT_TYPE, header::ETAG] {
        match headers.get(name) {
            None => out.push(0),
            Some(value) => {
                let bytes = value.as_bytes();
                let len = u32::try_from(bytes.len()).ok()?;
                out.push(1);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(bytes);
            }
        }
    }
    out.extend_from_slice(body);
    Some(out)
}

struct Answer<'a> {
    status: u16,
    received_at: u64,
    generation: u64,
    fingerprint: &'a [u8],
    content_type: Option<&'a [u8]>,
    etag: Option<&'a [u8]>,
    body: &'a [u8],
}

fn decode_answer(bytes: &[u8]) -> Option<Answer<'_>> {
    let (&layout, rest) = bytes.split_first()?;
    if !matches!(layout, ANSWER_LAYOUT | LEGACY_ANSWER_LAYOUT) || rest.len() < 2 + 8 + 8 + 32 {
        return None;
    }
    let status = u16::from_be_bytes(rest[..2].try_into().ok()?);
    StatusCode::from_u16(status).ok()?;
    let received_at = u64::from_be_bytes(rest[2..10].try_into().ok()?);
    let generation = u64::from_be_bytes(rest[10..18].try_into().ok()?);
    let fingerprint = &rest[18..50];
    let mut tail = &rest[50..];
    let (content_type, etag) = if layout == LEGACY_ANSWER_LAYOUT {
        let (&len, rest) = tail.split_first()?;
        let value = rest.get(..usize::from(len))?;
        tail = &rest[usize::from(len)..];
        let content_type = if value.is_empty() {
            None
        } else {
            HeaderValue::from_bytes(value).ok()?;
            Some(value)
        };
        (content_type, None)
    } else {
        (decode_header(&mut tail)?, decode_header(&mut tail)?)
    };
    Some(Answer {
        status,
        received_at,
        generation,
        fingerprint,
        content_type,
        etag,
        body: tail,
    })
}

fn decode_header<'a>(tail: &mut &'a [u8]) -> Option<Option<&'a [u8]>> {
    let (&present, rest) = tail.split_first()?;
    *tail = rest;
    match present {
        0 => Some(None),
        1 => {
            let len = usize::try_from(u32::from_be_bytes(tail.get(..4)?.try_into().ok()?)).ok()?;
            let end = 4usize.checked_add(len)?;
            let value = tail.get(4..end)?;
            HeaderValue::from_bytes(value).ok()?;
            *tail = &tail[end..];
            Some(Some(value))
        }
        _ => None,
    }
}

fn replay(answer: &[u8], fingerprint: &[u8; 32]) -> Response {
    let Some(answer) = decode_answer(answer) else {
        return unreadable_replay();
    };
    if answer.fingerprint != fingerprint.as_slice() {
        return mismatch();
    }
    let mut response = Response::new(Body::from(answer.body.to_vec()));
    *response.status_mut() = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::OK);
    for (name, bytes) in [
        (header::CONTENT_TYPE, answer.content_type),
        (header::ETAG, answer.etag),
    ] {
        if let Some(bytes) = bytes {
            // decode_answer validated every stored field before any reply is emitted.
            if let Ok(value) = HeaderValue::from_bytes(bytes) {
                response.headers_mut().insert(name, value);
            }
        }
    }
    response
        .headers_mut()
        .insert(REPLAYED, HeaderValue::from_static("true"));
    response
}

/// `GET /operations/{key}`: one idempotent operation of the caller's own, by its key.
pub(crate) async fn get_operation(
    State(handle): State<Arc<AppHandle>>,
    principal: Option<Extension<busbar_kernel::auth::AuthPrincipal>>,
    Path(key): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let app = handle.load();
    let actor = principal.map_or_else(
        || "anonymous".to_string(),
        |Extension(p)| p.actor_id().to_string(),
    );
    // The lookup below is keyed by the authenticated actor alone: `principal` can only refuse,
    // never widen what is read.
    if query.get("principal").is_some_and(|other| *other != actor) {
        return foreign_principal_refusal(&actor);
    }
    let missing = || err_json(&AdminError::not_found("operation"));
    if !valid_idempotency_key(&key) {
        return missing();
    }
    let Some(store) = operation_store(&app) else {
        return refusal(
            503,
            "unavailable",
            "service_unavailable",
            "operations are kept in the Store, which is unavailable",
        );
    };
    let now = match durable::store_now(&store).await {
        Ok(now) => now,
        Err(why) => {
            tracing::warn!(error = ?why, "operation lookup failed");
            return refusal(
                503,
                "unavailable",
                "service_unavailable",
                "the Store could not read this operation",
            );
        }
    };
    let looked = match durable::lookup(&store, &(actor.clone(), format!("op:{key}")), now).await {
        Ok(Some(looked)) => looked,
        Ok(None) => return missing(),
        Err(why) => {
            tracing::warn!(error = %why, "operation lookup failed");
            return refusal(
                503,
                "unavailable",
                "service_unavailable",
                "the Store could not read this operation",
            );
        }
    };
    let live = Live {
        incarnation: live_incarnation(),
        config_generation: app
            .config_generation
            .load(std::sync::atomic::Ordering::Acquire),
    };
    let body = match operation_body(&key, &actor, looked, &live) {
        Ok(body) => body,
        Err(refused) => return *refused,
    };
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            busbar_contract::protocol::APPLICATION_JSON,
        )],
        body.to_string(),
    )
        .into_response()
}

/// The closed reason of [`foreign_principal_refusal`] (`busbar_kernel::admin::reasons`).
const REASON_FOREIGN_PRINCIPAL: &str = "foreign_principal";

/// The 403 of `GET /operations/{key}` whose `principal` names someone other than the caller. An
/// operation is read only by the principal that sent it, at every scope (a `full` credential
/// included), so the answer names no scope and carries no `WWW-Authenticate` challenge: no
/// credential would pass. It is answered before the key is checked or the Store is read, so it is
/// the same for a known and an unknown key. The other name is caller input: never echoed, never
/// logged. The refusal is logged at `warn` with the caller and the request id the answer carries.
fn foreign_principal_refusal(actor: &str) -> Response {
    let response = gate::admin_error_envelope_with(
        403,
        "forbidden",
        Some(REASON_FOREIGN_PRINCIPAL),
        "an operation is read only by the principal that sent it: `principal` must be omitted or \
         name the caller",
        &busbar_contract::json::json!({}),
    );
    let request_id = response
        .headers()
        .get(gate::HEADER_REQUEST_ID)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    tracing::warn!(
        principal = %actor,
        request_id,
        reason = REASON_FOREIGN_PRINCIPAL,
        "GET /operations/{{key}} refused: `principal` names another principal"
    );
    response
}

/// What the serving process is, read once per `GET /operations/{key}`: an operation's `result`
/// is worked out against it when read, so no stored record changes after its reply was settled.
struct Live {
    incarnation: Option<&'static str>,
    config_generation: u64,
}

/// The `result` of an applied operation: what serves once it has completed, or `null` while it
/// has not. A restart's reply names the incarnation that accepted it (`incarnation_before`); it
/// has completed once a different incarnation serves, and its result is that incarnation and its
/// configuration generation. Any other applied operation completed with its reply: its result is
/// the configuration generation it left, and no incarnation, since it did not change process.
fn operation_result(
    response: &busbar_contract::json::Value,
    generation: u64,
    live: &Live,
) -> busbar_contract::json::Value {
    use busbar_contract::json::JsonValueTrait;
    let restarting = response.get("restarting").and_then(|v| v.as_bool()) == Some(true);
    if !restarting {
        return busbar_contract::json::json!({
            "incarnation": null, "config_generation": generation,
        });
    }
    let before = response.get("incarnation_before").and_then(|v| v.as_str());
    match (before, live.incarnation) {
        (Some(before), Some(now)) if before != now => busbar_contract::json::json!({
            "incarnation": now, "config_generation": live.config_generation,
        }),
        _ => busbar_contract::json::json!(null),
    }
}

/// The `GET /operations/{key}` record for what the idempotency store holds under `key`, or the
/// refusal when the stored bytes cannot be read.
fn operation_body(
    key: &str,
    actor: &str,
    looked: Looked,
    live: &Live,
) -> Result<busbar_contract::json::Value, Box<Response>> {
    let operation_id = operation_id(actor, key);
    Ok(match looked {
        Looked::Retained { receipt } => {
            let Some(intent) = decode_intent(&receipt) else {
                return Err(Box::new(unreadable_replay()));
            };
            busbar_contract::json::json!({
                "idempotency_key": key, "principal": actor, "operation_id": operation_id,
                "state": "in_flight", "status": null,
                "request_sha256": hex::encode(intent.fingerprint), "received_at": intent.received_at,
                "completed_at": null, "config_generation": intent.generation, "audit_seq": null,
                "response": null, "result": null,
            })
        }
        Looked::InFlight {
            request_sha256,
            received_at,
        } => busbar_contract::json::json!({
            "idempotency_key": key, "principal": actor, "operation_id": operation_id,
            "state": "in_flight", "status": null,
            "request_sha256": hex::encode(request_sha256), "received_at": received_at,
            "completed_at": null, "config_generation": null, "audit_seq": null,
            "response": null, "result": null,
        }),
        Looked::Done {
            answer,
            completed_at,
        } => {
            let Some(done) = decode_answer(&answer) else {
                return Err(Box::new(gate::admin_error_envelope(
                    500,
                    "internal",
                    "the stored answer is unreadable",
                )));
            };
            let response = busbar_contract::json::parse_value(done.body).unwrap_or_default();
            let rejected = done.status >= 400;
            let result = if rejected {
                busbar_contract::json::json!(null)
            } else {
                operation_result(&response, done.generation, live)
            };
            busbar_contract::json::json!({
                "idempotency_key": key, "principal": actor, "operation_id": operation_id,
                "state": if rejected { "rejected" } else { "applied" },
                "status": done.status,
                "request_sha256": hex::encode(done.fingerprint),
                "received_at": done.received_at, "completed_at": completed_at,
                "config_generation": done.generation, "audit_seq": null,
                "response": response, "result": result,
            })
        }
    })
}

#[cfg(test)]
#[path = "generation_tests.rs"]
mod tests;
