// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every refusal the native listener answers, written in one place. Core decides the row
//! (`busbar_kernel::auth::admission_table`), core writes the body before a caller is verified
//! (in the route's wire format where its plane declares D_REFUSAL_ENVELOPE, [`before_verification`]),
//! and a plane renders the same record in its wire format after. Nothing here closes a connection:
//! each function returns a response.

use std::sync::Arc;

use axum::response::Response;
use busbar_kernel::auth::admission_table::{BodyBy, Refusal};
use busbar_kernel::auth::core_answer;
use busbar_kernel::inbound::native::RequestBinding;
use busbar_kernel::inbound::request_snapshot::ChargedRequestSnapshot;
use busbar_kernel::plane_driver::port::PortSeat;
use busbar_kernel::plane_driver::port_session::ToClient;

use super::{data, InputError};

/// Whether a credential carrier of the route is on the request's head. It changes what core
/// records for an unverified request and, on a Bearer challenge, adds RFC 6750's
/// `error="invalid_token"` to the 401's `WWW-Authenticate`; never its status or body.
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
    data::refusal_response(
        core_answer::answer(refusal, &row, text, challenge).into_items(),
        &binding.request().storage(),
    )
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
        Some(rendered) => core_answer::in_dialect(core, refusal, rendered),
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
