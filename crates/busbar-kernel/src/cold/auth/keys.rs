// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code for `auth::challenge`, `auth::exchange` and `auth::self_keys`: a refused request's
//! challenge head, and the rare self-serve key mint (a token exchange) that owns its names once.

use std::fmt::Write as _;

use crate::auth::challenge::Quoted;

/// The `WWW-Authenticate` challenge of a refused request (RFC 6750 §3), written once in place.
/// `description` and `scope` arrive already filtered for the challenge's error.
#[cold]
pub(crate) fn www_authenticate(
    code: Option<&str>,
    resource_metadata: &str,
    description: Option<&str>,
    scope: Option<&str>,
) -> String {
    let sized =
        resource_metadata.len() + description.map_or(0, str::len) + scope.map_or(0, str::len);
    let mut out = String::with_capacity(96 + sized);
    let _ = write!(
        out,
        "Bearer resource_metadata=\"{}\"",
        Quoted(resource_metadata)
    );
    if let Some(code) = code {
        let _ = write!(out, ", error=\"{code}\"");
    }
    if let Some(d) = description {
        let _ = write!(out, ", error_description=\"{}\"", Quoted(d));
    }
    if let Some(s) = scope {
        let _ = write!(out, ", scope=\"{}\"", Quoted(s));
    }
    out
}

/// A refused request's challenge, rendered: `status`, the head fields (the JSON content type and
/// the challenge itself, the bare `Bearer` when the challenge is not a valid header value) and the
/// JSON body. Spelled only on a refusal.
#[cold]
#[inline(never)]
pub(crate) fn challenge_rendered(
    status: u32,
    challenge: String,
    body: &crate::auth::challenge::ChallengeBody<'_>,
) -> crate::plane_driver::Rendered {
    let www_authenticate = if axum::http::HeaderValue::from_str(&challenge).is_ok() {
        challenge.into_bytes()
    } else {
        b"Bearer".to_vec()
    };
    let mut rendered = crate::plane_driver::Rendered {
        status,
        fields: vec![
            (b"content-type".to_vec(), b"application/json".to_vec()),
            (b"www-authenticate".to_vec(), www_authenticate),
        ],
        body: Vec::with_capacity(128),
    };
    busbar_contract::json::to_writer(&mut rendered.body, body)
        .expect("the challenge is a JSON value");
    rendered
}

/// The personal budget group a self-serve key charges through (`user:<sub>`).
#[cold]
pub(crate) fn self_group(principal_id: &str) -> String {
    format!(
        "{}{}",
        crate::governance::SELF_KEY_GROUP_PREFIX,
        principal_id
    )
}

/// The audit row of a token exchange refused because its verified principal is held (`auth:<module>`
/// names the instance that identified it). Spelled only on that refusal.
#[cold]
#[inline(never)]
pub(crate) fn exchange_principal_held(module: &str) {
    crate::audit::auditlog::emit_admin_hostless_now(
        "principal_held",
        &format!("auth:{module}"),
        busbar_contract::vocab::OUTCOME_REFUSED,
        crate::audit::auditlog::PLUGIN_REFUSAL_PRINCIPAL,
    );
}
