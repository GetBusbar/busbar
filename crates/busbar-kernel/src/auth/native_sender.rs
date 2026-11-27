// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Sender-constrained credentials on the native DATA path: a token bound to a key is admitted only
//! with a proof of possession of that key, proven for this request.
//!
//! [`judge`] runs in `NativeDataRoute::prepare` before any verifier, on the frozen head. Which head
//! presents a sender-constrained credential, and how, is the owner's reading of it
//! (`issuer::seam::constraint`), the one reading core has:
//!
//! 1. **A token that is not bound, presented as it always was, is untouched**
//!    ([`Sender::Unconstrained`]): the route's own scans and its chain judge it as before.
//! 2. **A bound token presented as a bearer**, on any occurrence of any carrier the route reads,
//!    is refused.
//! 3. **A proof-of-possession presentation** must be the head's ONE credential and carry exactly
//!    ONE proof. The proof is judged by this deployment's own issuer of core credentials through
//!    its seam (`issuer::seam::judge`), the one implementation the door has always used, at the
//!    URL the request was received at ([`received_at`]).
//! 4. **Proven**, the token is the issuer's live grant ([`Sender::Proven`], its head restated by
//!    [`as_bearer`]): core alone admits it, through the chain's built-in member `keys`, and only
//!    on a route bound to exactly the audience the grant names (`native_keys::admit_issued`). No
//!    chain instance is ever handed it. A proof admits nothing by itself.
//!
//! Every refusal is the route's one 401 (`DataRefused::Credential`), with the route's own
//! challenge; the reason is recorded as BUSBAR-4032 (never the token, never the proof) and is not
//! told to the caller. A store that cannot answer is 503, never an admission. With no
//! authorization server no proof can be judged, so a proof-of-possession presentation is refused.

use std::sync::Arc;

use busbar_contract::secure::SecureString;

use super::native_chain::NativeChain;
use super::native_data::DataRefused;
use super::native_keys::HeadCredentials;
use crate::diagnostics::{diag_warn, AUTH_SENDER_CONSTRAINT_REFUSED};
use crate::inbound::request_snapshot::ChargedRequestSnapshot;
use crate::issuer::seam::{Constraint, Issued, IssuerVerdict};
use crate::state::App;

const AUTHORIZATION: &str = "authorization";
const BEARER: &str = "Bearer";

/// The URL a request was received at, as its proof must name it (RFC 9449 s4.3 (9)): the
/// origin of the route's public URL and the path as received, with no query and no fragment.
/// `None` where that URL cannot be stated: `public` is not an `http(s)` URL with a host and no
/// userinfo, or `path` is not an origin-form path.
pub(crate) fn received_at(public: &str, path: &str) -> Option<String> {
    let end = public.find(['?', '#']).unwrap_or(public.len());
    let (scheme, rest) = public[..end].split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if !path.starts_with('/') || path.contains(['?', '#']) {
        return None;
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "x2 (2A A5): one URL per proof-of-possession check, at most the configured public URL's origin plus the received path; the path is capped at ingress: every head reaches core through busbar/src/root/listener_native.rs decode_head, which refuses a request target over MAX_REQUEST_TARGET_BYTES (16 KiB) before it is copied, for HTTP/1, HTTP/2 and every plugin TransportPort alike (core runs no hyper server)"
        )
    )]
    Some([scheme, "://", authority, path].concat())
}

/// What the issuer's verdict on a proof-of-possession presentation means to admission: only a
/// live grant whose bound key this proof possessed goes on, as the facts the issuer asserts about
/// it; anything else is the one 401 (the issuer logged why); an issuer that cannot answer is 503.
pub(crate) fn verdict(verdict: IssuerVerdict) -> Result<Issued, DataRefused> {
    match verdict {
        IssuerVerdict::Live(issued) if issued.bound => Ok(issued),
        IssuerVerdict::Unavailable => Err(DataRefused::Unavailable),
        IssuerVerdict::Live(_) => {
            refused("proof_not_bound");
            Err(DataRefused::Credential)
        }
        IssuerVerdict::NotMine => {
            refused("token_not_issued_here");
            Err(DataRefused::Credential)
        }
        IssuerVerdict::Dead => {
            refused("proof_refused");
            Err(DataRefused::Credential)
        }
    }
}

/// The one way a sender-constraint refusal is recorded on this path: the reason, never the token
/// or the proof.
fn refused(reason: &'static str) {
    diag_warn!(
        AUTH_SENDER_CONSTRAINT_REFUSED,
        surface = "native",
        reason,
        "sender-constrained credential refused"
    );
}

/// The head a proven presentation is judged by from here on: the request exactly as received,
/// its proof-of-possession `Authorization` line restated as `Bearer <token>` (the chain's members
/// and the route's audience and standing checks read a bearer) and its spent proof (the field
/// `proof_field`) left out (no member and no plane is handed it). Only its restated head is a new
/// copy, charged to the same request as the original; its method, target, peer and body are the
/// original's own bytes, charged once ([`ChargedRequestSnapshot::restate_headers`]). A request
/// that cannot pay for the restated head is refused.
pub(crate) fn as_bearer(
    original: &Arc<ChargedRequestSnapshot>,
    token: &str,
    proof_field: &str,
) -> Result<Arc<ChargedRequestSnapshot>, DataRefused> {
    // The one new copy of the credential: wiped when this returns, like the view's own bytes
    // when the view is dropped.
    let mut bearer = SecureString::with_capacity(BEARER.len() + 1 + token.len());
    bearer.push_str(BEARER);
    bearer.push(' ');
    bearer.push_str(token);
    let kept = original
        .headers()
        .filter(|(name, _)| !name.eq_ignore_ascii_case(proof_field))
        .count();
    let restated = original
        .headers()
        .filter(|(name, _)| !name.eq_ignore_ascii_case(proof_field))
        .map(|(name, value)| {
            if name.eq_ignore_ascii_case(AUTHORIZATION) {
                (name, bearer.as_str().as_bytes())
            } else {
                (name, value)
            }
        });
    ChargedRequestSnapshot::restate_headers(original, restated, kept)
        .map_err(|_| DataRefused::Capacity)
}

/// A request's sender constraint, judged.
pub(crate) enum Sender {
    /// No proof-of-possession presentation and no bound token: the head as received, for the
    /// route's own scans and its chain (the lines already read, [`HeadCredentials`]).
    Unconstrained,
    /// A bound token whose proof of possession was proven for this request: the head restated
    /// with its proof spent ([`as_bearer`]), and what the issuer asserts about the grant. Its one
    /// credential is that token, judged by core alone (`native_keys::admit_issued`): no chain
    /// instance is handed it.
    Proven(Arc<ChargedRequestSnapshot>, Issued),
}

/// Judge the sender constraint of one request on a native DATA route, before any verifier.
/// `cred_header`: the route's own credential header. `public_url`: the public URL the route's
/// plane states (the audience it is bound to), whose origin the proof must name.
pub(crate) async fn judge(
    app: &App,
    head: &HeadCredentials,
    chain: &NativeChain,
    cred_header: Option<&str>,
    public_url: Option<&str>,
) -> Result<Sender, DataRefused> {
    // The open relay (`anonymous` alone) reads no credential, so none is judged.
    if chain.is_open() {
        return Ok(Sender::Unconstrained);
    }
    // The lines the head was read into once ([`HeadCredentials`]), not the head again: every
    // line the owner reads of a head (`authorization`, the chain's carriers, the proof field), in
    // head order; it reads no other. The owner is asked once: the same reading states each bearer
    // line's verdict, which the bound-carrier scan consumes (`native_data::scan_bound_carriers`).
    let snapshot = head.snapshot();
    let presented = head.ask_owner(|name| {
        chain.reads_header(name)
            || cred_header.is_some_and(|header| header.eq_ignore_ascii_case(name))
    });
    let (authorization, token, proof) = match presented {
        Constraint::Unbound => return Ok(Sender::Unconstrained),
        Constraint::Refused(reason) => return Err(refuse(reason.as_str())),
        Constraint::Proof {
            authorization,
            token,
            proof,
        } => (authorization, token, proof),
    };
    // A proof was read, so an owner is linked; only a deployment that built one can judge it.
    let (Some(issuer), Some(proof_field)) =
        (app.issuer.as_ref(), crate::issuer::seam::proof_field())
    else {
        return Err(refuse("unverifiable"));
    };
    let Some(htu) = public_url.and_then(|public| received_at(public, snapshot.path())) else {
        return Err(refuse("no_public_url"));
    };
    // The presentation as received, lent: no copy of the credential is made to judge it.
    let fields = [(AUTHORIZATION, authorization), (proof_field, proof)];
    let presentation = crate::issuer::seam::Presentation {
        method: snapshot.method(),
        url: &htu,
        fields: &fields,
    };
    let issued = verdict(crate::issuer::seam::judge(issuer, presentation).await)?;
    let view = as_bearer(snapshot, token, proof_field)?;
    Ok(Sender::Proven(view, issued))
}

fn refuse(reason: &'static str) -> DataRefused {
    refused(reason);
    DataRefused::Credential
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/native_sender_tests.rs"]
mod tests;
