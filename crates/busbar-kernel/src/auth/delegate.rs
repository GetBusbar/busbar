// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DELEGATED CREDENTIAL'S DATA-PLANE SURFACE (A2, design section 5), beside `/auth/token`:
//! `POST /auth/delegate` mints a delegate of the caller (there is no list: nothing is stored) and
//! `DELETE /auth/delegate/{id}` revokes one. Core names no plane here: scope
//! kinds and audiences are data.
//!
//! The path and every path under it are core's on every boot, whether `delegated_mint` is enabled
//! or not: a plane's data or upgrade route on one is refused when its routes are planned
//! (`plane_driver::port_routes`), and a plugin route on one is refused when plugin routes are
//! confined (`plugin_routes`). Either would otherwise answer a delegate request in core's place.

/// The delegate collection: `POST` mints. There is no `GET`: nothing is stored to list.
pub(crate) const AUTH_DELEGATE_PATH: &str = "/auth/delegate";

/// One delegated token by id: `DELETE` revokes it.
pub(crate) const AUTH_DELEGATE_ITEM_PATH: &str = "/auth/delegate/{id}";

/// Whether a route pattern claims the delegate surface: the collection itself, or any path under
/// it (a literal, a parameter or a catch-all segment after `/auth/delegate/`). A pattern that only
/// shares a prefix of the last segment (`/auth/delegates`) is another path, and a parameter beside
/// the `delegate` literal (`/auth/{name}`) is no claim on it (the router prefers the literal).
pub(crate) fn claims_delegate_path(pattern: &str) -> bool {
    pattern
        .strip_prefix(AUTH_DELEGATE_PATH)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::diagnostics::Diagnostic;
use crate::governance::delegate_mint::{CallerOrigin, DelegateRequest, MintCaller, MintRefusal};
use crate::governance::delegate_revoke::RevokeRefusal;

use crate::governance::signing::AudienceRule;

/// The once-shown mint answer. The token is in this body and nowhere else: never logged.
#[derive(serde::Serialize)]
struct Minted<'a> {
    id: &'a str,
    #[serde(serialize_with = "shown_once")]
    token: &'a busbar_contract::secure::SecureString,
    exp: u64,
}

/// The minted token written into the once-shown mint response: the intended, documented plaintext
/// egress of the issued token (`SecureString` serializes a marker everywhere else).
fn shown_once<S: serde::Serializer>(
    token: &&busbar_contract::secure::SecureString,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(token.as_str())
}

/// A refusal's body: the stable `BUSBAR-NNNN` code and the refused rule.
#[derive(serde::Serialize)]
struct Refused {
    #[serde(serialize_with = "banner_text")]
    code: crate::diagnostics::Banner,
    error: &'static str,
}

/// The banner as its `BUSBAR-NNNN` text, written straight into the body (no owned copy).
fn banner_text<S: serde::Serializer>(
    banner: &crate::diagnostics::Banner,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(banner)
}

/// The verified caller of a delegate route: the head judged by the deployment's data chain with
/// the delegate surface's audience rule ([`AudienceRule::Protected`]), decided in the verifier.
struct Caller {
    core: crate::auth::native_keys::CoreKey,
    sender_constrained: bool,
    snapshot: Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>,
}

fn caller(app: &crate::state::App, req: &Request<Body>) -> Result<Caller, Box<Response>> {
    let gov = app.governance.as_deref();
    let (Some(chain), Some(snapshot)) = (
        app.native_data.as_deref(),
        req.extensions()
            .get::<Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>>()
            .cloned(),
    ) else {
        return Err(Box::new(super::exchange::unverified(false)));
    };
    // The head's credential lines, read once for both judgements below. A request that cannot
    // pay for them is refused as each judgement's own reading was.
    let Ok(head) = crate::auth::native_keys::HeadCredentials::read(Arc::clone(&snapshot), chain)
    else {
        return Err(Box::new(
            crate::limits::admission::inbound_overloaded_response(),
        ));
    };
    // The owner's one reading of these lines states each bearer line's verdict, which the scan
    // below consumes; no sender constraint is judged on this surface, so its answer is not read
    // (a non-`Unbound` head always has a line the scan refuses: a proof-scheme or a bound line).
    let _ = head.ask_owner(|name| chain.reads_header(name));
    // The `/auth/token` rule: a sender-constrained presentation never yields a plain bearer.
    let sender_constrained = crate::auth::sender::proof_token(req.headers()).is_some()
        || crate::auth::native_data::refuse_sender_bound(
            &head,
            chain,
            None,
            chain.consumes("authorization"),
        )
        .is_err();
    let issuer = app.issuer();
    let protects = |audience: &str| crate::issuer::seam::protects(issuer, audience);
    match crate::auth::native_keys::judge_for(
        &head,
        chain,
        None,
        gov,
        AudienceRule::Protected(&protects),
        snapshot.now_s(),
    ) {
        Ok(Some(core)) => Ok(Caller {
            core,
            sender_constrained,
            snapshot,
        }),
        Ok(None) | Err(super::native_data::DataRefused::Credential) => {
            Err(Box::new(super::exchange::unverified(true)))
        }
        Err(_) => Err(Box::new(
            crate::limits::admission::inbound_overloaded_response(),
        )),
    }
}

fn refused(status: StatusCode, diag: &Diagnostic, error: &'static str) -> Response {
    let body = Refused {
        code: diag.banner(),
        error,
    };
    (status, axum::Json(body)).into_response()
}

/// The status and stable code of one mint refusal: 403 per mint rule, 429 rate, 413 size, 503
/// signer.
fn mint_refused(refusal: MintRefusal) -> Response {
    use crate::diagnostics as d;
    let (status, diag) = match refusal {
        MintRefusal::Disabled => (StatusCode::FORBIDDEN, &d::DELEGATE_MINT_DISABLED),
        MintRefusal::PrincipalNotAllowed => {
            (StatusCode::FORBIDDEN, &d::DELEGATE_PRINCIPAL_NOT_ALLOWED)
        }
        MintRefusal::ForeignAuthority
        | MintRefusal::SynthesizedPrincipal
        | MintRefusal::Ticket
        | MintRefusal::ChildUnit
        | MintRefusal::AdminKey => (StatusCode::FORBIDDEN, &d::DELEGATE_CALLER_REFUSED),
        MintRefusal::SenderConstrained => (StatusCode::FORBIDDEN, &d::DELEGATE_SENDER_CONSTRAINED),
        MintRefusal::SubjectHeld => (StatusCode::FORBIDDEN, &d::DELEGATE_SUBJECT_HELD),
        MintRefusal::ScopeInvalid | MintRefusal::ScopeNotHeld => {
            (StatusCode::FORBIDDEN, &d::DELEGATE_SCOPE_REFUSED)
        }
        MintRefusal::AudienceChanged => (StatusCode::FORBIDDEN, &d::DELEGATE_AUDIENCE_REFUSED),
        MintRefusal::TtlRefused | MintRefusal::CallerExpired => {
            (StatusCode::FORBIDDEN, &d::DELEGATE_TTL_REFUSED)
        }
        MintRefusal::DepthExceeded => (StatusCode::FORBIDDEN, &d::DELEGATE_DEPTH_EXCEEDED),
        MintRefusal::CeilingUnenforced => (StatusCode::FORBIDDEN, &d::DELEGATE_CEILING_REFUSED),
        MintRefusal::RateLimited | MintRefusal::RateTableFull => {
            (StatusCode::TOO_MANY_REQUESTS, &d::DELEGATE_RATE_LIMITED)
        }
        MintRefusal::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, &d::DELEGATE_TOKEN_TOO_LARGE),
        MintRefusal::ClaimsRefused | MintRefusal::RandomUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            &d::DELEGATE_SIGNER_UNAVAILABLE,
        ),
    };
    refused(status, diag, refusal.reason())
}

/// `POST /auth/delegate`: mint a delegate of the verified caller. Only calls the mint service.
pub(crate) async fn mint(
    State(handle): State<Arc<crate::state::AppHandle>>,
    req: Request<Body>,
) -> Response {
    let app = handle.load();
    let caller = match caller(&app, &req) {
        Ok(caller) => caller,
        Err(answer) => return *answer,
    };
    let Ok(request) = busbar_contract::json::parse::<DelegateRequest>(caller.snapshot.body())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let signer = app
        .governance
        .as_deref()
        .and_then(|gov| gov.signing_material().map(|material| (gov, material)));
    let Some((gov, material)) = signer else {
        return mint_refused_signer();
    };
    let Some(keyset) = material.delegates() else {
        return mint_refused_signer();
    };
    let minted = gov.mint_delegate(
        keyset,
        &app.mint_policy,
        &MintCaller {
            authority: Some(caller.core.authority()),
            origin: CallerOrigin::Direct,
            sender_constrained: caller.sender_constrained,
            via: None,
        },
        &request,
        caller.snapshot.now_s(),
    );
    match minted {
        Ok(minted) => (
            StatusCode::OK,
            axum::Json(Minted {
                id: &minted.id,
                token: &minted.token,
                exp: minted.exp,
            }),
        )
            .into_response(),
        Err(refusal) => mint_refused(refusal),
    }
}

fn mint_refused_signer() -> Response {
    refused(
        StatusCode::SERVICE_UNAVAILABLE,
        &crate::diagnostics::DELEGATE_SIGNER_UNAVAILABLE,
        "delegate signer unavailable",
    )
}

/// `DELETE /auth/delegate/{id}`: revoke one delegated token. 204; 404 for any id that is not the
/// caller root's (no existence leak). Only calls the revoke service.
pub(crate) async fn revoke(
    State(handle): State<Arc<crate::state::AppHandle>>,
    req: Request<Body>,
) -> Response {
    let app = handle.load();
    let caller = match caller(&app, &req) {
        Ok(caller) => caller,
        Err(answer) => return *answer,
    };
    let Some(id) = req
        .uri()
        .path()
        .strip_prefix(AUTH_DELEGATE_PATH)
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|id| !id.is_empty() && !id.contains('/'))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(gov) = app.governance.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(material) = gov.signing_material() else {
        return mint_refused_signer();
    };
    let Some(keyset) = material.delegates() else {
        return mint_refused_signer();
    };
    let revoked = gov
        .revoke_delegate(
            keyset,
            &app.mint_policy,
            caller.core.authority(),
            id,
            caller.snapshot.now_s(),
        )
        .await;
    match revoked {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(refusal) => revoke_refused(&refusal),
    }
}

/// The status and stable code of one revoke refusal: 404 for an id that is not the caller root's,
/// 429 rate, 503 store.
fn revoke_refused(refusal: &RevokeRefusal) -> Response {
    match refusal {
        RevokeRefusal::NotFound | RevokeRefusal::ForeignAuthority => {
            StatusCode::NOT_FOUND.into_response()
        }
        RevokeRefusal::RateLimited => refused(
            StatusCode::TOO_MANY_REQUESTS,
            &crate::diagnostics::DELEGATE_RATE_LIMITED,
            "rate limited",
        ),
        RevokeRefusal::Store(_) => refused(
            StatusCode::SERVICE_UNAVAILABLE,
            &crate::diagnostics::DELEGATE_REVOKE_STORE_UNAVAILABLE,
            "delegate revoke store unavailable",
        ),
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/delegate_refusal_tests.rs"]
mod delegate_refusal_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/delegate_revoke_refusal_tests.rs"]
mod delegate_revoke_refusal_tests;
