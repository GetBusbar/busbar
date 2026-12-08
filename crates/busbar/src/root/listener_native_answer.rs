// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every refusal the native listener answers, written in one place. Core decides the row
//! (`busbar_kernel::auth::admission_table`), core writes the body before a caller is verified
//! (in the route's wire format where its plane declares D_REFUSAL_ENVELOPE, [`before_verification`]),
//! and a plane renders the same record in its wire format after. Nothing here closes a connection:
//! each function returns a response.

use std::sync::Arc;

use axum::response::Response;
use busbar_contract::route::RouteAuth;
use busbar_kernel::auth::admission_table::{BodyBy, Refusal};
use busbar_kernel::auth::core_answer;
use busbar_kernel::auth::native_chain::{NativeChain, Stamp};
use busbar_kernel::inbound::native::{RequestBinding, RouteTarget};
use busbar_kernel::inbound::request_snapshot::ChargedRequestSnapshot;
use busbar_kernel::plane_driver::port::PortSeat;
use busbar_kernel::plane_driver::port_session::ToClient;

use super::{data, InputError};

/// Whether a credential carrier of the route is on the request's head. It changes what core
/// records for an unverified request and, on a Bearer challenge, adds RFC 6750's
/// `error="invalid_token"` to the 401's `WWW-Authenticate`; never its status or body.
/// A4 design 3: whether the listener data chain's responders run on this request and its answer carries
/// their stamp, by route class alone (never by which plane serves it). Every plane line does (its public
/// lines and served `/.well-known/*` documents included: browser clients fetch them cross-origin), as do
/// a keyed core route, core's other public documents (a protected resource's metadata) and a head no
/// route matched. Core's reserved routes (`/auth/token`, health probes, the connect door) are called
/// server to server and an operator route lives on the admin door: neither does.
pub(super) fn stamps(binding: &RequestBinding) -> bool {
    match binding.route().target() {
        RouteTarget::Plane(_) | RouteTarget::Unrouted | RouteTarget::Core(RouteAuth::Key) => true,
        RouteTarget::Core(RouteAuth::None) => {
            !busbar_kernel::plugin_routes::is_core_reserved(path_of(&binding.head().target))
        }
        RouteTarget::Core(RouteAuth::Admin) => false,
    }
}

/// The path of a request target: what precedes its query.
pub(super) fn path_of(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

/// A4 design 3: run `chain`'s responders on this request once ([`RequestBinding::respond`]) and keep
/// their stamp on the binding. Answers the status a responder named, for core to answer instead of
/// routing.
pub(super) async fn respond(
    binding: &RequestBinding,
    chain: &NativeChain,
) -> Result<Option<u16>, InputError> {
    let deadline = binding.deadline().ok_or(InputError::Invalid)?;
    let mono_ns = binding.mono_ns().ok_or(InputError::Invalid)?;
    let cx = busbar_ports::CallCx {
        deadline,
        request_id: binding.invocation().request_id().get(),
        stack: Default::default(),
        mono_ns,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    Ok(binding.respond(chain, cx).await)
}

/// A4 design 3: core's answer when a responder named a status (a browser's preflight from an allowed
/// origin): that status, an empty body, the request's stamp on its head. No unit is opened, no money
/// moves and no plane is called.
pub(super) fn responded(binding: &RequestBinding, status: u16) -> Result<Response, InputError> {
    tracing::debug!(status, "native request responded");
    let mut response = data::refusal_response(
        vec![
            ToClient::Head {
                status,
                fields: Vec::new(),
            },
            ToClient::End,
        ],
        &binding.request().storage(),
    )?;
    if let Some(stamp) = binding.stamp() {
        stamp_head(&mut response, stamp);
    }
    Ok(response)
}

/// A4 design 3: write a request's stamp onto its answer's head, just before the head is composed. The
/// responders own CORS: every `access-control-*` field core or the plane wrote is dropped, and each
/// field the stamp names replaces the answer's own (set), except `vary`, whose tokens are appended to the
/// answer's, each once. A switch of protocols (101) carries none: an upgraded connection has no CORS.
/// Applying a stamp twice gives the same head.
pub(super) fn stamp_head(response: &mut Response, stamp: &Stamp) {
    use axum::http::header::{HeaderName, HeaderValue, VARY};
    if response.status() == axum::http::StatusCode::SWITCHING_PROTOCOLS {
        return;
    }
    let headers = response.headers_mut();
    let owned: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("access-control-"))
        .cloned()
        .collect();
    for name in owned {
        headers.remove(name);
    }
    // Every name the stamp sets is cleared once, then the stamp's fields are appended in chain order.
    for (name, _) in stamp.fields() {
        if name != VARY.as_str() {
            if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
                headers.remove(name);
            }
        }
    }
    let mut vary: Vec<String> = headers
        .get_all(VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|listed| listed.trim().to_ascii_lowercase())
        .filter(|listed| !listed.is_empty())
        .collect();
    let stated = vary.len();
    for (name, value) in stamp.fields() {
        if name == VARY.as_str() {
            let Ok(value) = std::str::from_utf8(value) else {
                continue;
            };
            for listed in value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                let listed = listed.to_ascii_lowercase();
                if !vary.contains(&listed) {
                    vary.push(listed);
                }
            }
            continue;
        }
        // The decoder admitted only lowercase token names and values without CR, LF or NUL; a field
        // core still cannot write is left out (a stamp only ever loosens what a browser may read).
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value),
        ) else {
            continue;
        };
        headers.append(name, value);
    }
    if vary.len() != stated {
        if let Ok(value) = HeaderValue::from_str(&vary.join(", ")) {
            headers.insert(VARY, value);
        }
    }
}

pub(super) fn presented(binding: &RequestBinding, carriers: &[Box<str>]) -> bool {
    binding.head().fields.iter().any(|(name, _)| {
        carriers
            .iter()
            .any(|carrier| carrier.eq_ignore_ascii_case(name))
    })
}

/// Core's own answer to `refusal`: core's one shape. `text`: the words of a row that has none of
/// its own. `challenge`: the route's declared challenge (used only by a row that sends one).
pub(super) fn core(
    binding: &RequestBinding,
    refusal: Refusal,
    verified: bool,
    text: &str,
    challenge: Option<&str>,
) -> Result<Response, InputError> {
    let row = refusal.row(verified);
    tracing::debug!(
        row = row.row,
        status = row.status,
        code = row.code,
        "native request refused"
    );
    // An admin refusal is private; a body over the cap is answered in the admin envelope.
    let mut answer = core_answer::answer(refusal, &row, text, challenge);
    if let RouteTarget::Core(RouteAuth::Admin) = binding.route().target() {
        if matches!(refusal, Refusal::BodyTooLarge) {
            answer =
                core_answer::admin_body_too_large(&row, binding.invocation().request_id().get());
        }
        answer
            .fields
            .push((b"cache-control".to_vec(), b"no-store".to_vec()));
    }
    data::refusal_response(answer.into_items(), &binding.request().storage())
}

/// The one answer to a request that is not verified: on a route its chain denied, and on no
/// route. The same status and bytes whatever the route, so a caller that has not authenticated
/// learns nothing about which routes exist; only the `WWW-Authenticate` text is the route's own,
/// where its protocol's specification requires one.
pub(super) fn unverified(
    binding: &RequestBinding,
    carriers: &[Box<str>],
    challenge: Option<&str>,
) -> Result<Response, InputError> {
    core(
        binding,
        Refusal::Unverified {
            presented: presented(binding, carriers),
        },
        false,
        "",
        challenge,
    )
}

/// Core's answer to `refusal`, decided before its caller was verified, on the plane route
/// `route` of `seat`. Where the route's plane declared it renders every refusal there
/// (D_REFUSAL_ENVELOPE), the body is the plane's rendering of the row in its wire format, the plane
/// lent the route's method and path alone; the status, the challenge and the headers the row fixes
/// stay core's, and a rejected credential is rendered as an absent one, so every unverified caller
/// of the route is given the same bytes. A route with no envelope, or a plane that cannot render,
/// gets core's own answer.
pub(super) fn before_verification(
    binding: &RequestBinding,
    refusal: Refusal,
    challenge: Option<&str>,
    seat: &PortSeat,
    route: u32,
) -> Result<Response, InputError> {
    let row = refusal.row(false);
    tracing::debug!(
        row = row.row,
        status = row.status,
        code = row.code,
        "native request refused"
    );
    let core = core_answer::answer(refusal, &row, "", challenge);
    let head = binding.head();
    let record = core_answer::record_before_verification(refusal);
    let answer = match seat
        .driver
        .render_unverified(route, &head.method, &head.target, &record)
    {
        Some(rendered) => core_answer::in_wire_format(core, refusal, rendered),
        None => core,
    };
    data::refusal_response(answer.into_items(), &binding.request().storage())
}

/// A refusal the walk decided at the plane's FORWARD for a key without the grant carries core's
/// generic `insufficient_scope` challenge (`port_admission::challenge_scope_refusal`); on a route
/// that declares its challenge, the declared parameters (`resource_metadata`) are written into it
/// exactly as core's row 10 answer writes them, and a declared challenge in another scheme sends
/// none. Any other answer is left as it is.
pub(super) fn declare_scope_challenge(response: &mut Response, declared: Option<&str>) {
    use axum::http::header::WWW_AUTHENTICATE;
    let Some(declared) = declared else {
        return;
    };
    let Some(generic) = core_answer::challenge_field(Refusal::ScopeDenied, None) else {
        return;
    };
    if response
        .headers()
        .get(WWW_AUTHENTICATE)
        .is_none_or(|value| value.as_bytes() != generic.as_slice())
    {
        return;
    }
    match core_answer::challenge_field(Refusal::ScopeDenied, Some(declared))
        .and_then(|value| axum::http::HeaderValue::from_bytes(&value).ok())
    {
        Some(value) => {
            response.headers_mut().insert(WWW_AUTHENTICATE, value);
        }
        None => {
            response.headers_mut().remove(WWW_AUTHENTICATE);
        }
    }
}

/// What a refusal after verification is rendered with: the route's plane, on the head it was
/// lent, with the route's credential carriers withheld.
pub(super) struct Renderer<'a> {
    pub(super) seat: &'a PortSeat,
    pub(super) route: u32,
    pub(super) head: &'a Arc<ChargedRequestSnapshot>,
    pub(super) withheld: &'a Arc<[Box<str>]>,
    pub(super) request_id: u64,
}

/// The answer to `refusal` on a route. Before verification core writes it (the data path's
/// [`before_verification`] lends a D_REFUSAL_ENVELOPE route's plane the body). After, the plane renders core's record in its wire format where the table says the plane
/// writes the body; core's shape is used when the plane cannot, and core adds the headers the
/// row fixes (`Retry-After`, `Allow`, `WWW-Authenticate`) whoever wrote the body.
pub(super) fn route(
    binding: &RequestBinding,
    refusal: Refusal,
    verified: bool,
    text: &'static str,
    challenge: Option<&str>,
    renderer: Option<Renderer<'_>>,
) -> Result<Response, InputError> {
    let row = refusal.row(verified);
    let (BodyBy::Plane, Some(renderer)) = (row.by, renderer) else {
        return core(binding, refusal, verified, text, challenge);
    };
    let record = core_answer::client_refusal(&row, text);
    let mut items = crate::root::port_mount::upgrade_refusal_items(
        renderer.seat,
        renderer.route,
        renderer.head,
        renderer.withheld,
        renderer.request_id,
        record,
    );
    // The headers the row fixes are core's, whatever wire format the body is in.
    if let Some(ToClient::Head { fields, .. }) = items.first_mut() {
        if let Some(seconds) = row.retry_after_s {
            if !fields
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(b"retry-after"))
            {
                fields.push((b"retry-after".to_vec(), seconds.to_string().into_bytes()));
            }
        }
        if let Some(methods) = row.allow {
            fields.push((b"allow".to_vec(), core_answer::allow_value(methods)));
        }
        // The challenge is core's too (owner rule 42: a key without the grant is told
        // `insufficient_scope` in it, RFC 6750 §3.1), replacing any the plane wrote.
        if let Some(value) = core_answer::challenge_field(refusal, challenge) {
            fields.retain(|(name, _)| !name.eq_ignore_ascii_case(b"www-authenticate"));
            fields.push((b"www-authenticate".to_vec(), value));
        }
    }
    tracing::debug!(
        row = row.row,
        status = row.status,
        code = row.code,
        "native request refused after verification"
    );
    data::refusal_response(items, &binding.request().storage())
}
