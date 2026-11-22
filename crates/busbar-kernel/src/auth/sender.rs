// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Sender-constrained credentials AT THE DOOR: a token bound to a key is admitted only with a proof
//! of possession of that key, proven for this request.
//!
//! Which credential is bound, the `Authorization` scheme of a proof-of-possession presentation and
//! the head field its proof travels in are the owner's (`issuer::seam::bound`, `proof_scheme`,
//! `proof_field`); core names none of them. The door decides three things before the chain runs:
//!
//! 1. **A proof-of-possession presentation.** With an authorization server configured: exactly one
//!    proof, judged by the issuer of core credentials (`issuer::seam::judge`), which admits only a
//!    live grant whose bound key this very proof possessed. Proven, the token goes to the chain
//!    exactly as a bearer would, so the chain still verifies its signature, issuer and audience.
//!    Anything else is refused. With none, the presentation cannot be verified, so it is refused:
//!    it never falls through to another carrier.
//! 2. **A key-bound token presented as a bearer**, on any occurrence of any carrier, is refused
//!    whether or not an authorization server is configured.
//! 3. **Everything else is untouched**, and that is most requests: a token that was never bound
//!    takes the bearer path it always took. A build that links no owner binds nothing.
//!
//! Every refusal is recorded as BUSBAR-4032 (never the token) and explained to the caller in the
//! owner's words (`issuer::seam::constraint_texts`). The owner's binding test reads an unverified
//! credential, which is sound for the reason `auth::audience` gives: here it only ever REFUSES. A
//! proven presentation still has to pass the chain's real signature check.

use crate::diagnostics::{diag_warn, AUTH_SENDER_CONSTRAINT_REFUSED};
use crate::issuer::seam;
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderName, Method};

/// A request's sender constraint, judged. A proven token is lent from the request's own head
/// (`'h`): a holder that keeps it past the request makes its own copy.
pub(crate) enum SenderConstraint<'h> {
    Unconstrained,

    Proven(&'h str),

    Refused(Refusal),
}

/// Why a sender-constrained presentation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A proof-of-possession presentation whose proof is missing, duplicated or did not verify.
    ProofFailed,
    /// A key-bound token presented as a bearer, on any carrier.
    BoundBearer,
    /// A proof-of-possession presentation this deployment cannot verify (no authorization server).
    Unverifiable,
}

impl Refusal {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProofFailed => "proof_failed",
            Self::BoundBearer => "bound_bearer",
            Self::Unverifiable => "unverifiable",
        }
    }

    /// What the caller is told, in the owner's words. With no authorization server a bound bearer
    /// cannot be fixed by adding a proof, so it is told what it can do: present an unbound token.
    /// A build that links no owner refuses nothing, so it has nothing to say.
    #[must_use]
    pub fn description(self, no_authorization_server: bool) -> &'static str {
        let Some(texts) = seam::constraint_texts() else {
            return "";
        };
        match self {
            Self::ProofFailed => texts.proof_failed,
            Self::BoundBearer if !no_authorization_server => texts.bound_bearer,
            Self::BoundBearer | Self::Unverifiable => texts.unverifiable,
        }
    }
}

/// The surface a sender-constraint refusal happened on, as BUSBAR-4032 names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Surface {
    Door,
    Plane,
    Exchange,
    Session,
}

impl std::fmt::Display for Surface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Door => "door",
            Self::Plane => "plane",
            Self::Exchange => "exchange",
            Self::Session => "session",
        })
    }
}

/// The one way a sender-constraint refusal is made: recorded (never the token), then returned.
fn refused(
    reason: Refusal,
    surface: Surface,
    no_authorization_server: bool,
) -> SenderConstraint<'static> {
    diag_warn!(
        AUTH_SENDER_CONSTRAINT_REFUSED,
        surface = %surface,
        reason = %reason.as_str(),
        no_authorization_server,
        "sender-constrained credential refused"
    );
    SenderConstraint::Refused(reason)
}

/// The token of a proof-of-possession presentation the request's `Authorization` carries, read in
/// place: its scheme is the owner's (`issuer::seam::proof_scheme`). `None` where the build links no
/// owner.
pub(crate) fn proof_token(headers: &HeaderMap) -> Option<&str> {
    let proof_scheme = seam::proof_scheme()?;
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case(proof_scheme) && !token.is_empty()).then_some(token)
}

/// The head field a proof of possession is carried in, as the owner names it
/// (`issuer::seam::proof_field`); `None` where the build links no owner.
pub(crate) fn proof_field() -> Option<HeaderName> {
    seam::proof_field().map(HeaderName::from_static)
}

pub(crate) async fn judge<'h>(
    app: &crate::state::App,
    method: &Method,
    path: &str,
    headers: &'h HeaderMap,
    surface: Surface,
) -> SenderConstraint<'h> {
    judge_method(app, method.as_str(), path, headers, surface).await
}

pub(crate) async fn judge_method<'h>(
    app: &crate::state::App,
    method: &str,
    path: &str,
    headers: &'h HeaderMap,
    surface: Surface,
) -> SenderConstraint<'h> {
    // The owner builds a handle on every boot, dormant or serving: only a serving one verifies.
    let no_authorization_server = !seam::serves(app.issuer());
    if let Some(token) = proof_token(headers) {
        let Some(issuer) = app.issuer().filter(|_| !no_authorization_server) else {
            return refused(Refusal::Unverifiable, surface, no_authorization_server);
        };
        // A proof-of-possession scheme was read, so an owner is linked and names its proof field.
        let Some(field) = seam::proof_field() else {
            return refused(Refusal::ProofFailed, surface, no_authorization_server);
        };

        let mut proofs = headers.get_all(field).iter();
        let proof = match (proofs.next(), proofs.next()) {
            (Some(proof), None) => proof.to_str().ok(),
            _ => None,
        };
        let Some(proof) = proof else {
            return refused(Refusal::ProofFailed, surface, no_authorization_server);
        };
        // The proof names the URL the request was received at: core's public origin and the path
        // as received (`native_sender::received_at`). With no public URL there is no issuer identity, so
        // nothing can be proven.
        let Some(url) = app
            .public_url
            .as_deref()
            .and_then(|public| super::native_sender::received_at(public, path))
        else {
            return refused(Refusal::ProofFailed, surface, no_authorization_server);
        };
        let Some(authorization) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
            return refused(Refusal::ProofFailed, surface, no_authorization_server);
        };
        let fields = [("authorization", authorization), (field, proof)];
        let presented = seam::Presentation {
            method,
            url: &url,
            fields: &fields,
        };
        // Only a live grant whose bound key this very proof possessed goes on; the chain then
        // judges the token as any bearer.
        return match seam::judge(issuer, presented).await {
            seam::IssuerVerdict::Live(issued) if issued.bound => SenderConstraint::Proven(token),
            _ => refused(Refusal::ProofFailed, surface, no_authorization_server),
        };
    }

    // Every field the deployment's data chain reads a credential from (`NativeChain::reads_header`:
    // its members' D_CRED_HEADER and its `keys` member's carriers), every occurrence, in one pass
    // over the head: the chain this head goes on to (BA-F-9) is never handed a bound token on any
    // of them. `Authorization` is read as a bearer below.
    let data_chain_bound = app.native_data.as_deref().is_some_and(|chain| {
        headers.iter().any(|(name, value)| {
            *name != AUTHORIZATION
                && chain.reads_header(name.as_str())
                && value.to_str().is_ok_and(seam::bound)
        })
    });
    if data_chain_bound {
        return refused(Refusal::BoundBearer, surface, no_authorization_server);
    }
    match bearer_constraint(headers, app.auth.carriers()) {
        SenderConstraint::Refused(reason) => refused(reason, surface, no_authorization_server),
        unconstrained => unconstrained,
    }
}

/// A bound token on any occurrence of any configured carrier, or of `Authorization` as a bearer,
/// is refused: duplicate or secondary carriers cannot hide it behind an unbound candidate.
fn bearer_constraint(headers: &HeaderMap, carriers: &[HeaderName]) -> SenderConstraint<'static> {
    if carries_bound(headers, carriers)
        || (!carriers.contains(&AUTHORIZATION) && carries_bound(headers, &[AUTHORIZATION]))
    {
        return SenderConstraint::Refused(Refusal::BoundBearer);
    }
    SenderConstraint::Unconstrained
}

/// Whether any occurrence of any of `carriers` holds a key-bound token (`Authorization` read as a
/// bearer).
pub(crate) fn carries_bound(headers: &HeaderMap, carriers: &[HeaderName]) -> bool {
    carriers.iter().any(|name| carrier_bound(headers, name))
}

/// Whether any occurrence of the one carrier `name` holds a key-bound token (`Authorization` read
/// as a bearer), as the owner reads it (`issuer::seam::bound`).
pub(crate) fn carrier_bound(headers: &HeaderMap, name: &HeaderName) -> bool {
    // Inspect every occurrence: choosing only the first lets duplicate carriers hide a bound
    // credential while another reader takes a different occurrence.
    headers.get_all(name).iter().any(|value| {
        let Ok(value) = value.to_str() else {
            return false;
        };
        if *name == AUTHORIZATION {
            super::AuthMiddleware::extract_bearer_token(value).is_some_and(seam::bound)
        } else {
            seam::bound(value)
        }
    })
}

/// A line session presents one credential for its whole life and can never carry a per-request
/// proof of possession, so a bound credential is always refused there. Records BUSBAR-4032 and
/// answers `true` when it refuses.
pub fn refuse_bound_session(token: &str, no_authorization_server: bool) -> bool {
    if !seam::bound(token) {
        return false;
    }
    let _ = refused(
        Refusal::Unverifiable,
        Surface::Session,
        no_authorization_server,
    );
    true
}

#[cfg(test)]
#[path = "tests/dpop_tests.rs"]
mod dpop_tests;
