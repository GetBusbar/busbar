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
use crate::diagnostics::{diag_error, TOKEN_EXCHANGE_MINT_FAILED};

pub(crate) const AUTH_TOKEN_PATH: &str = "/auth/token";

pub(crate) async fn exchange(
    State(handle): State<Arc<crate::state::AppHandle>>,
    req: Request<Body>,
) -> Response {
    let app = handle.load();

    let req = match crate::auth::login::seam::credential_form(handle.clone(), req).await {
        Ok(answered) => return answered,
        Err(req) => *req,
    };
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
    let keys = DeterministicEd25519Keys::new(gov, provider, team, granted_scopes, provisioner);
    match issue_key(&keys, principal, ttl, false).await {
        Ok(issued) => {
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
    claim: impl std::future::Future<Output = bool>,
) -> Result<(SelfMint<'a>, &'a str, Arc<crate::governance::GovState>), ExchangeError> {
    // Every refusal of a verified identity below is audited once (rate limited), then returned.
    let audited = |error: ExchangeError| {
        if let super::ChainVerdict::Identified {
            module, principal, ..
        } = verdict
        {
            audit_exchange_refusal(&error, module, &principal.id);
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
        DataRefused::Unavailable | DataRefused::Capacity => {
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

/// How long one (principal, reason) refusal stays one audit row.
const REFUSAL_AUDIT_WINDOW_NS: u64 = 60_000_000_000;
/// Most (module, principal, reason) windows held at once; past it a new key is written unlimited (the
/// row is never skipped), so a flood of distinct principals cannot grow memory.
const REFUSAL_AUDIT_KEYS: usize = 4096;

type RefusalKey = (String, String, &'static str);
type RefusalWindows = std::collections::BTreeMap<RefusalKey, (u64, u64)>;

static REFUSAL_WINDOWS: std::sync::Mutex<RefusalWindows> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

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
/// exchange of a verified identity: at most once per (module, principal, reason) per 60 s. Only
/// the module, reason class and principal id are written, never the token. A subject unsafe as a
/// self-serve subject is never written, whatever the reason: the row is attributed to the host
/// and the window keyed by module.
#[cold]
#[inline(never)]
fn audit_exchange_refusal(error: &ExchangeError, module: &str, principal: &str) {
    keep_refusal_sweep();
    audit_exchange_refusal_at(
        &REFUSAL_WINDOWS,
        error,
        module,
        principal,
        crate::store::monotonic_ns(),
    );
}

/// [`audit_exchange_refusal`] on `windows` at the monotonic reading `now` (the table and the window
/// clock a test injects).
#[cold]
#[inline(never)]
fn audit_exchange_refusal_at(
    windows: &std::sync::Mutex<RefusalWindows>,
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
    // Repeats inside a window are counted, never dropped: the count is written when the key is
    // next written, or by the sweep once the window has expired. A key the full table cannot hold
    // (after it gave up its expired windows) is counted under its module and reason with no
    // subject, the same bucket as an unsafe subject: the table grows by at most one key per
    // (module, reason), so a flood of distinct subjects is never written or warned unlimited.
    let (suppressed, owed, principal) = {
        let mut windows = windows.lock().unwrap_or_else(|e| e.into_inner());
        let mut key = (module.to_string(), principal.to_string(), reason);
        let mut owed = Vec::new();
        if windows.len() >= REFUSAL_AUDIT_KEYS && !windows.contains_key(&key) {
            owed = take_expired(&mut windows, now);
            if windows.len() >= REFUSAL_AUDIT_KEYS {
                key = (module.to_string(), String::new(), reason);
            }
        }
        let suppressed = match windows.get_mut(&key) {
            Some((at, count)) if now.saturating_sub(*at) < REFUSAL_AUDIT_WINDOW_NS => {
                *count = count.saturating_add(1);
                None
            }
            Some((at, count)) => {
                let carried = *count;
                *at = now;
                *count = 0;
                Some(carried)
            }
            None => {
                // Past the cap only the subject-less bucket of a (module, reason) is added.
                windows.insert(key.clone(), (now, 0));
                Some(0)
            }
        };
        (suppressed, owed, key.1)
    };
    write_owed(owed);
    let Some(suppressed) = suppressed else {
        return;
    };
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
    write_refusal_row(module, &principal, reason, suppressed);
}

/// The one `self_serve.mint` rejected row for (module, principal, reason), with the repeats its
/// window suppressed (`;suppressed=<n>` on the resource when there were any). An empty principal
/// (an unsafe subject) is written as the host.
fn write_refusal_row(module: &str, principal: &str, reason: &str, suppressed: u64) {
    let resource = if suppressed == 0 {
        format!("exchange:{module}#{reason}")
    } else {
        format!("exchange:{module}#{reason};suppressed={suppressed}")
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

/// Remove every window expired at `now`; answer those that owe a suppressed count.
fn take_expired(windows: &mut RefusalWindows, now: u64) -> Vec<(RefusalKey, u64)> {
    let mut owed = Vec::new();
    windows.retain(|key, (at, count)| {
        let open = now.saturating_sub(*at) < REFUSAL_AUDIT_WINDOW_NS;
        if !open && *count > 0 {
            owed.push((key.clone(), *count));
        }
        open
    });
    owed
}

/// Write each owed count, outside the table's lock.
fn write_owed(owed: Vec<(RefusalKey, u64)>) {
    for ((module, principal, reason), suppressed) in owed {
        write_refusal_row(&module, &principal, reason, suppressed);
    }
}

/// Write, then drop, every window of `windows` that has expired at `now`.
#[cold]
#[inline(never)]
fn sweep_refusal_windows_at(windows: &std::sync::Mutex<RefusalWindows>, now: u64) {
    let owed = take_expired(&mut windows.lock().unwrap_or_else(|e| e.into_inner()), now);
    write_owed(owed);
}

/// At shutdown, before the audit queue's last drain: every count still owed is written and the
/// table is emptied (each window is treated as expired).
#[cold]
#[inline(never)]
pub fn write_owed_refusal_counts() {
    sweep_refusal_windows_at(&REFUSAL_WINDOWS, u64::MAX);
}

/// The sweep the host's refresher runs once a window, so a window expired at `t` is written and
/// gone by `t` plus one window: an owed count is written at most two windows after its key's row.
struct RefusalSweep;

impl crate::refresh::Refreshable for RefusalSweep {
    fn refresh(&self, now: std::time::Instant) -> std::time::Instant {
        sweep_refusal_windows_at(&REFUSAL_WINDOWS, crate::store::monotonic_ns());
        now + std::time::Duration::from_nanos(REFUSAL_AUDIT_WINDOW_NS)
    }
}

/// Keep the one [`RefusalSweep`] in the host's refresher, the first time a refusal is audited.
fn keep_refusal_sweep() {
    static SWEEP: std::sync::OnceLock<Arc<RefusalSweep>> = std::sync::OnceLock::new();
    SWEEP.get_or_init(|| {
        let sweep = Arc::new(RefusalSweep);
        let kept = Arc::downgrade(&sweep) as std::sync::Weak<dyn crate::refresh::Refreshable>;
        let due = std::time::Instant::now()
            + std::time::Duration::from_nanos(REFUSAL_AUDIT_WINDOW_NS);
        if let Err(why) = crate::refresh::keep(kept, due) {
            // The refresher's own start failure: owed counts are then written when a full table
            // sweeps and at shutdown.
            tracing::error!(
                reason = why,
                "the token-exchange refusal sweep is not running: owed refusal counts are written at shutdown"
            );
        }
        sweep
    });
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
                "could not issue a key".into(),
            )
        }
    };
    (status, axum::Json(ExchangeRefused { error: msg })).into_response()
}

#[cfg(test)]
#[path = "tests/exchange_tests.rs"]
mod tests;
