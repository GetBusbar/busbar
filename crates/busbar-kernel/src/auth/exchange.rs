// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};

use super::native_data::DataRefused;
use super::self_keys::{
    admit_self_mint, issue_key, DeterministicEd25519Keys, ExchangeError, HandleProvisioner,
    IssuedKey, SelfMint,
};
use crate::auth::login_limits::LoginGuard;
use crate::diagnostics::{coded, diag_error, TOKEN_EXCHANGE_MINT_FAILED};

pub(crate) const AUTH_TOKEN_PATH: &str = "/auth/token";

/// The path a headless self mint's audit row names: the token exchange at [`AUTH_TOKEN_PATH`].
const TOKEN_EXCHANGE_THROUGH: &str = "token-exchange POST /auth/token";

/// `POST /auth/token` of a generation that serves a hosted credential (form) login, as its router
/// was assembled ([`crate::auth::login::LoginRoutes::credential_form`]): the credential-form seam
/// answers a submission it owns; any other POST is the headless [`exchange`]'s.
pub(crate) async fn exchange_or_credential_form(
    State(handle): State<Arc<crate::state::AppHandle>>,
    req: Request<Body>,
) -> Response {
    match crate::auth::login::seam::credential_form(handle.clone(), req).await {
        Ok(answered) => answered,
        Err(req) => exchange(State(handle), *req).await,
    }
}

/// `POST /auth/token`, the headless token exchange. Mounted alone for a generation with no bound
/// credential login, so such a POST does no credential work; with one, behind
/// [`exchange_or_credential_form`].
pub(crate) async fn exchange(
    State(handle): State<Arc<crate::state::AppHandle>>,
    req: Request<Body>,
) -> Response {
    let app = handle.load();

    // Whether the head carries a credential the data chain reads: it changes only the challenge of
    // the one unverified answer (RFC 6750 §3.1 `invalid_token`), never its status or bytes.
    let presented = presented(app.native_data.as_deref(), req.headers());

    // Always judged: a bound token must never be swapped for an unbound key, AS or not. A
    // sender-constrained presentation no proof can help (no authorization server), or a bound
    // token presented as a bearer, is refused here and told why; a proof-of-possession presentation this
    // deployment can prove is proven once, by the data chain's judgement below.
    let provable = crate::issuer::seam::serves(app.issuer())
        && crate::auth::sender::proof_token(req.headers()).is_some();
    if !provable {
        if let crate::auth::sender::SenderConstraint::Refused(reason) = crate::auth::sender::judge(
            &app,
            req.method(),
            req.uri().path(),
            req.headers(),
            crate::auth::sender::Surface::Exchange,
        )
        .await
        {
            // With no authorization server no proof can help, so the caller is told so.
            let reason = if !crate::issuer::seam::serves(app.issuer()) {
                crate::auth::sender::Refusal::Unverifiable
            } else {
                reason
            };
            return refusal(&ExchangeError::SenderConstraint(reason), presented);
        }
    }

    // BA-F-9: the head is judged by the deployment's data chain alone (`App::native_data`), on the
    // head the native listener charged for this request. With either missing nobody is verified.
    let (Some(chain), Some(snapshot)) = (
        app.native_data.clone(),
        req.extensions()
            .get::<Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>>()
            .cloned(),
    ) else {
        return refusal(&ExchangeError::Unauthorized, presented);
    };
    // The operation's one monotonic reading, and one wall reading for its key policy.
    let mono_ns = crate::store::monotonic_ns();
    let cx = busbar_ports::CallCx {
        deadline: busbar_contract::mono_instant::instant_at(mono_ns) + super::AUTH_ADMISSION_WAIT,
        request_id: 0,
        stack: Default::default(),
        mono_ns,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    let prepared = match super::native_data::judge_head(
        &app,
        &chain,
        snapshot,
        None,
        app.public_url.as_deref(),
        cx,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(refused) => return judged_refusal(refused, presented),
    };
    // A core-signed key is never exchanged; the open relay's principal is nobody's identity.
    if prepared.core_key().is_some() {
        return refusal(&ExchangeError::StaticKeyPresented, presented);
    }
    if prepared.is_anonymous() || prepared.fresh(crate::store::now()).is_err() {
        return refusal(&ExchangeError::Unauthorized, presented);
    }
    let identity = prepared.identity();
    let verdict = super::ChainVerdict::Identified {
        module: prepared.provider_text(),
        principal: super::principal_of_identity(identity),
        resolved: None,
        signed_authority: None,
    };

    // CA-5 (IF §12.29): a principal whose linked subject is INACTIVE in a provisioning instance that links this
    // inbound instance is refused before any mint; no plugin is asked. No probe when nothing links it.
    if let super::ChainVerdict::Identified {
        module, principal, ..
    } = &verdict
    {
        if crate::holds::held_now(module, &principal.id) {
            crate::cold::auth::keys::exchange_principal_held(module);
            return held_refusal();
        }
    }

    let (
        SelfMint {
            principal,
            team,
            granted_scopes,
            ttl,
        },
        provider,
        gov,
    ) = match admit_exchange_mint(
        &verdict,
        app.role_bindings(),
        &app.mint_policy,
        app.self_key_ttl_secs,
        app.governance.as_ref(),
        app.login_guard(),
        async {
            matches!(
                prepared.claim_classified().await,
                super::native_admin::NativeReplayClaim::Claimed
            )
        },
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(error) => return refusal(&error, presented),
    };

    let provisioner = Arc::new(HandleProvisioner::new(handle.clone(), principal.id.clone()));
    // The provider's name is read off the verdict for the length of this exchange: no copy.
    let keys = DeterministicEd25519Keys::new(gov, provider, team, granted_scopes, provisioner)
        .adopting_unnamed();
    match issue_key(&keys, principal, ttl, false).await {
        Ok(issued) => {
            // Audited as a hosted sign-in's key is, through the same admin-log append; the row
            // takes the subject and group, never the key. A refusal is audited by the self mint.
            crate::audit_ring::AUDIT.record_row(crate::auth::login::self_key_minted_row(
                &principal.id,
                &issued.group,
                false,
                TOKEN_EXCHANGE_THROUGH,
            ));
            let base_url = app.public_url.as_deref().unwrap_or("");
            (
                StatusCode::OK,
                axum::Json(exchange_ok_body(&issued, base_url)),
            )
                .into_response()
        }
        Err(e) => refusal(&e, presented),
    }
}

async fn admit_exchange_mint<'a>(
    verdict: &'a super::ChainVerdict,
    bindings: &crate::config::RoleBindings,
    policy: &crate::governance::mint_policy::MintPolicy,
    default_ttl: u64,
    governance: Option<&Arc<crate::governance::GovState>>,
    refusals: &LoginGuard,
    claim: impl std::future::Future<Output = bool>,
) -> Result<(SelfMint<'a>, &'a str, Arc<crate::governance::GovState>), ExchangeError> {
    // Every refusal of a verified identity below is audited once (through the node's one audit
    // gate, rate limited), then returned.
    let audited = |error: ExchangeError| {
        if let super::ChainVerdict::Identified {
            module, principal, ..
        } = verdict
        {
            audit_exchange_refusal(refusals, &error, module, &principal.id);
        }
        error
    };
    let admitted = admit_self_mint(verdict, bindings, policy, default_ttl).map_err(audited)?;
    let super::ChainVerdict::Identified {
        module: provider, ..
    } = verdict
    else {
        return Err(ExchangeError::Unauthorized);
    };
    let Some(gov) = governance.cloned() else {
        return Err(ExchangeError::MintFailed(std::borrow::Cow::Borrowed(
            "governance is disabled: cannot mint keys",
        )));
    };
    // The identity's replay claim is won last, after every decision that could still refuse.
    if !claim.await {
        return Err(audited(ExchangeError::ReplayLost));
    }
    Ok((admitted, provider.as_str(), gov))
}

/// The answer to an exchange the data chain did not verify: a verifier (or the gateway) that
/// could not answer is not a denial (503 with `Retry-After`, never 401); anything else is the one
/// 401.
fn judged_refusal(refused: DataRefused, presented: bool) -> Response {
    match refused {
        DataRefused::Unavailable | DataRefused::Capacity | DataRefused::UnpaidCredentials => {
            crate::limits::admission::inbound_overloaded_response()
        }
        _ => unverified(presented),
    }
}

/// The once-shown mint response, borrowed from the issued key, in member order. The key stays
/// sealed in the body; it is exposed only as the response is written.
#[derive(serde::Serialize)]
struct ExchangeOk<'a> {
    #[serde(serialize_with = "shown_once")]
    api_key: &'a busbar_contract::redacted::Secret<String>,
    base_url: &'a str,
    exp: u64,
    group: &'a str,
    key_id: &'a str,
}

/// The issued key written into the once-shown mint response: the intended, documented plaintext
/// egress of the issued token (`Secret` has no `Serialize`).
fn shown_once<S: serde::Serializer>(
    secret: &&busbar_contract::redacted::Secret<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.expose(&crate::seal::lend()))
}

fn exchange_ok_body<'a>(issued: &'a IssuedKey, base_url: &'a str) -> ExchangeOk<'a> {
    ExchangeOk {
        api_key: &issued.secret,
        base_url,
        exp: issued.exp,
        group: &issued.group,
        key_id: &issued.key_id,
    }
}

/// An exchange refusal's body, `{"error":..}`.
#[derive(serde::Serialize)]
struct ExchangeRefused {
    error: std::borrow::Cow<'static, str>,
}

/// A sender-constraint refusal's body, `{"error":"sender_constrained",..}`.
#[derive(serde::Serialize)]
struct SenderConstrained {
    error: &'static str,
    error_description: &'static str,
}

/// Whether the head carries a field the data chain reads a credential from (its `keys` member's
/// carriers and its instances' D_CRED_HEADERs). No chain reads anything: nothing was presented.
fn presented(
    chain: Option<&crate::auth::native_chain::NativeChain>,
    headers: &axum::http::HeaderMap,
) -> bool {
    chain.is_some_and(|chain| {
        chain
            .key_carriers()
            .chain(chain.carriers())
            .any(|carrier| headers.contains_key(carrier))
    })
}

/// The one answer every unverified caller receives, here as on every route and on none
/// (`core_answer::unverified`): the same status, head fields and bytes. `presented` adds only
/// RFC 6750's `error="invalid_token"` to its challenge (RFC 9110 section 15.5.2: a 401 carries
/// `WWW-Authenticate`).
pub(crate) fn unverified(presented: bool) -> Response {
    let answer = crate::auth::core_answer::unverified(presented, None);
    let Ok(status) = StatusCode::from_u16(answer.status) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut response = (status, Body::from(answer.body)).into_response();
    for (name, value) in answer.fields {
        if let (Ok(name), Ok(value)) = (
            axum::http::HeaderName::from_bytes(&name),
            axum::http::HeaderValue::from_bytes(&value),
        ) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

/// The challenge of the one unverified answer (`presented`: with `error="invalid_token"`).
fn challenge(presented: bool) -> axum::http::HeaderValue {
    unverified(presented)
        .headers()
        .get(axum::http::header::WWW_AUTHENTICATE)
        .cloned()
        .unwrap_or_else(|| {
            axum::http::HeaderValue::from_static(crate::auth::core_answer::GENERIC_CHALLENGE)
        })
}

/// CA-5: the verified principal is held (R_DENIED). Audited `principal_held` at the call.
fn held_refusal() -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(ExchangeRefused {
            error: "identity is deactivated by its provisioning directory".into(),
        }),
    )
        .into_response()
}

/// How long one (module, principal, reason) refusal stays one audit row, seconds: the latch the
/// refusal holds in the one audit gate (`login_limits::node::AuditGate`).
const REFUSAL_AUDIT_WINDOW_SECS: u64 = 60;

/// The token-exchange refusal audit's clock: monotonic seconds, the gate's `now`.
pub(crate) fn refusal_now() -> u64 {
    crate::store::monotonic_ns() / 1_000_000_000
}

/// The reason class and published code of an exchange refusal that is audited at the admission
/// point (a held principal, a held key and a mint failure are recorded where they happen).
fn refusal_class(
    e: &ExchangeError,
) -> Option<(&'static str, &'static crate::diagnostics::Diagnostic)> {
    use crate::diagnostics as d;
    Some(match e {
        ExchangeError::SelfMintDisabled => {
            ("self_mint_disabled", &d::TOKEN_EXCHANGE_SELF_MINT_DISABLED)
        }
        ExchangeError::Unbound => ("unbound", &d::TOKEN_EXCHANGE_UNBOUND),
        ExchangeError::OverCeiling(_) => ("over_ceiling", &d::TOKEN_EXCHANGE_OVER_CEILING),
        ExchangeError::BadSubject => ("bad_subject", &d::SELF_SUBJECT_UNSAFE),
        ExchangeError::ReplayLost => ("replay_lost", &d::TOKEN_EXCHANGE_REPLAY_LOST),
        _ => return None,
    })
}

/// One `self_serve.mint` row, outcome `rejected`, on `exchange:<module>#<reason>` for a refused
/// exchange of a verified identity, through the node's one audit gate (`refusals`, the login
/// guard's): at most once per (module, principal, reason) per window, repeats counted. Only the
/// module, reason class and principal id are written, never the token. A subject unsafe as a
/// self-serve subject is never written, whatever the reason: the row is attributed to the host
/// and the latch is the subject-less one of (module, reason).
#[cold]
#[inline(never)]
fn audit_exchange_refusal(
    refusals: &LoginGuard,
    error: &ExchangeError,
    module: &str,
    principal: &str,
) {
    audit_exchange_refusal_at(refusals, error, module, principal, refusal_now());
}

/// [`audit_exchange_refusal`] at the monotonic second `now` (the clock a test injects).
#[cold]
#[inline(never)]
fn audit_exchange_refusal_at(
    refusals: &LoginGuard,
    error: &ExchangeError,
    module: &str,
    principal: &str,
    now: u64,
) {
    let Some((reason, diag)) = refusal_class(error) else {
        return;
    };
    // The subject is tested here for every reason: `SelfMintDisabled` and `Unbound` are raised
    // before the mint's own subject check, so an unsafe subject reaches this point under them too.
    let principal = if super::self_keys::self_sub_safe(principal) {
        principal
    } else {
        ""
    };
    crate::diag_debug!(diag, module = %module, reason, "token-exchange refused");
    // The latch's action is the row's resource head; repeats inside a window are counted on it,
    // never dropped: written with the key's next row, or by the guard's sweep once the window has
    // passed. A new subject the budget or a full gate holds back is counted under the subject-less
    // latch of (module, reason), so a flood of distinct subjects is never written or warned
    // unlimited.
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "cold refusal audit, at most once per (module, principal, reason) per window: the row's resource is the configured module name and a static reason class, so its size is bounded by configuration, never by the request"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold refusal audit, at most once per (module, principal, reason) per window: the row's resource is the configured module name and a static reason class, so its size is bounded by configuration, never by the request"
        )
    )]
    let resource = format!("exchange:{module}#{reason}");
    let decision =
        refusals.admit_exchange_refusal(&resource, principal, REFUSAL_AUDIT_WINDOW_SECS, now);
    write_owed_refusals(decision.owed);
    if !decision.record {
        return;
    }
    // A second use of a single-use credential can mean a captured one: warned once per window per
    // key, with the row (the caller still gets the one unverified 401).
    if matches!(error, ExchangeError::ReplayLost) {
        crate::diag_warn!(
            diag,
            module = %module,
            reason,
            "token-exchange refused: a single-use credential was presented again"
        );
    }
    let principal = if decision.bucketed { "" } else { principal };
    write_refusal_row(&resource, principal, decision.carried);
}

/// The one `self_serve.mint` rejected row on `resource` (`exchange:<module>#<reason>`) for
/// `principal`, with the repeats its key suppressed (`;suppressed=<n>` when there were any). An
/// empty principal (an unsafe subject, or the subject-less latch) is written as the host.
fn write_refusal_row(resource: &str, principal: &str, suppressed: u64) {
    let resource: std::borrow::Cow<'_, str> = if suppressed == 0 {
        resource.into()
    } else {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_macros,
                reason = "cold refusal audit row, written at most once per latch window: the resource is the configured module plus a static reason class and a u64 count, bounded by configuration"
            )
        )]
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold refusal audit row, written at most once per latch window: the resource is the configured module plus a static reason class and a u64 count, bounded by configuration"
            )
        )]
        format!("{resource};suppressed={suppressed}").into()
    };
    crate::audit::auditlog::emit_admin_hostless_now(
        crate::off_path::governance::self_serve::SELF_SERVE_MINT_ACTION,
        &resource,
        crate::audit_ring::OUTCOME_REJECTED,
        if principal.is_empty() {
            crate::audit::auditlog::PLUGIN_REFUSAL_PRINCIPAL
        } else {
            principal
        },
    );
}

/// Write each count the gate owes, `(resource, principal, count)`, outside its lock: a full gate's
/// expired latches, and the guard's sweep and shutdown write (`LoginGuard::write_owed`).
pub(crate) fn write_owed_refusals(owed: Vec<(String, String, u64)>) {
    for (resource, principal, suppressed) in owed {
        write_refusal_row(&resource, &principal, suppressed);
    }
}

fn refusal(e: &ExchangeError, presented: bool) -> Response {
    let (status, msg): (StatusCode, std::borrow::Cow<'static, str>) = match e {
        // RFC 9110 section 15.5.2: a 401 carries `WWW-Authenticate`. A bound token presented as a
        // bearer is a credential presented and rejected (RFC 6750 section 3.1 `invalid_token`).
        ExchangeError::SenderConstraint(reason) => {
            let mut response = (
                StatusCode::UNAUTHORIZED,
                axum::Json(SenderConstrained {
                    error: "sender_constrained",
                    error_description: reason.description(false),
                }),
            )
                .into_response();
            response
                .headers_mut()
                .insert(axum::http::header::WWW_AUTHENTICATE, challenge(true));
            return response;
        }
        ExchangeError::StaticKeyPresented => (
            StatusCode::BAD_REQUEST,
            "present an IdP identity, not a busbar key".into(),
        ),
        ExchangeError::Unauthorized | ExchangeError::ReplayLost => return unverified(presented),
        ExchangeError::SelfMintDisabled => (
            StatusCode::FORBIDDEN,
            crate::diagnostics::coded(
                &crate::diagnostics::TOKEN_EXCHANGE_SELF_MINT_DISABLED,
                "self-serve minting is disabled by policy",
            )
            .into(),
        ),
        ExchangeError::Unbound => (
            StatusCode::FORBIDDEN,
            crate::diagnostics::coded(
                &crate::diagnostics::TOKEN_EXCHANGE_UNBOUND,
                "no self-serve grant for this identity",
            )
            .into(),
        ),
        // The flat data-plane envelope, carrying the coded reason (no new top-level field).
        ExchangeError::Held(reason) => (StatusCode::FORBIDDEN, reason.message().into()),
        ExchangeError::BadSubject => (
            StatusCode::FORBIDDEN,
            crate::diagnostics::coded(
                &crate::diagnostics::SELF_SUBJECT_UNSAFE,
                "identity is not a valid subject",
            )
            .into(),
        ),
        ExchangeError::OverCeiling(_) => (
            StatusCode::FORBIDDEN,
            crate::diagnostics::coded(
                &crate::diagnostics::TOKEN_EXCHANGE_OVER_CEILING,
                "the key this identity would mint is over the mint ceiling (auth.policy)",
            )
            .into(),
        ),
        ExchangeError::MintFailed(detail) => {
            diag_error!(TOKEN_EXCHANGE_MINT_FAILED, error = %detail, "token-exchange mint failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                coded(&TOKEN_EXCHANGE_MINT_FAILED, "could not issue a key").into(),
            )
        }
    };
    (status, axum::Json(ExchangeRefused { error: msg })).into_response()
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/exchange_tests.rs"]
mod tests;
