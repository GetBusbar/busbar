// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RFC 9449 DPoP AT THE RESOURCE (rc1's `busbar-core-oauth2` `sender.rs` and `seam_judge`): the engine's
//! [`SenderConstraint`], read before any verifier runs.
//!
//! 1. **A token that is not bound, presented as it always was, is untouched** (`Unbound`): the chain judges it.
//! 2. **A bound token presented as a bearer** (any `cnf.jkt`, on any `authorization` line or declared carrier) is
//!    refused (s7.2). Reading `cnf` off an unverified payload is sound: by itself it only ever refuses.
//! 3. **A DPoP presentation** (`Authorization: DPoP <token>`) must be the head's ONE credential with ONE `DPoP`
//!    proof: a whole s4.3 proof for this method and URL (`htm`, `htu` the public origin and the path as received,
//!    `iat` in the window, a `jti`), its `ath` the token's hash, its key the token's own `cnf.jkt`, the token live
//!    here, and its `jti` claimed once, last, so a refused presentation spends nothing. Proven, core admits the
//!    token as this issuer's (`Proven`); the spent proof field is withheld from every upstream (`door`).
//!
//! A DPoP presentation of another issuer's token is the chain's (a member that declares its proof carrier verifies
//! it; none does, and it is the one 401). A deployment whose issuer serves nothing (`Dormant`) verifies no proof: a
//! bound bearer is refused (rc1's `unverifiable`), and every other head goes on to the chain.

use std::sync::{Arc, OnceLock, PoisonError};
use std::time::SystemTime;

use busbar_engine::authn::{Constraint, Reading, SenderConstraint, CARRIERS};
use busbar_engine::pipeline::{Door, VerifiedToken};
use busbar_plugin_sdk::records::{tag as g, Records};
use oauth_as::dpop::verify_proof_with_crypto as verify_proof;
use oauth_as::jwt::{CompactJws, JwsVerifiers};
use oauth_as::store::Storage as _;
use oauth_as::token::IssuedToken;

use super::sign::{Es256Verifier, Facade, Ps256Verifier};
use super::Issuer;

/// The proof header (RFC 9449 s4.1), lowercase as core compares head fields.
const PROOF_FIELD: &str = "dpop";
/// The `Authorization` scheme of a DPoP presentation (RFC 9449 s7.1).
const SCHEME: &str = "DPoP";
/// RFC 9449 s7.1: the proof is missing, duplicated, or did not verify for this request and token.
const BAD_PROOF: &[u8] = br#"DPoP error="invalid_dpop_proof", algs="ES256 PS256", error_description="A DPoP-bound access token needs its DPoP proof (RFC 9449), and this one did not verify.""#;
/// RFC 9449 s7.2: a bound token presented as a bearer.
const BOUND_BEARER: &[u8] = br#"DPoP error="invalid_token", algs="ES256 PS256", error_description="This access token is DPoP-bound (cnf.jkt) and cannot be presented as a bearer token (RFC 9449 section 7.2). Present it with the DPoP scheme and a DPoP proof.""#;
/// RFC 9449 s7.1: a DPoP presentation that is not the head's one credential, or of a token not bound to its proof key
/// and live here.
const BAD_TOKEN: &[u8] = br#"DPoP error="invalid_token", algs="ES256 PS256""#;
/// rc1's `unverifiable`: this deployment verifies no proof.
const UNVERIFIABLE: &[u8] = br#"Bearer error="invalid_token", error_description="This deployment does not verify DPoP proofs, so a DPoP-bound or DPoP-scheme presentation cannot be accepted (RFC 9449). Present an unbound bearer token.""#;

busbar_engine::impl_one! {
    /// Whether a token presented as a bearer is DPoP-bound: any `cnf.jkt` on its unverified payload (rc1's
    /// `seam_bound`). A malformed jkt must not turn a sender-constrained credential into an ordinary bearer.
    fn bound(token: &str) -> bool { CompactJws::parse(token.trim()).is_ok_and(|jws| jws.payload.get("cnf").is_some_and(|cnf| cnf.get("jkt").is_some())) }
}

/// rc1's `seam_constraint` over a head: every occurrence of `authorization`, of the proof field and of every carrier
/// the chain declared. `Ok(None)`: unbound; `Ok(Some((token, proof)))`: the one DPoP presentation and its one proof.
fn read(head: Records<'_>) -> Result<Option<(&str, &str)>, &'static [u8]> {
    let carriers = CARRIERS.read().unwrap_or_else(PoisonError::into_inner);
    let (mut dpop, mut dpop_lines, mut other_lines, mut bound_bearer) = (None, 0, 0, false);
    let (mut proof, mut proof_lines) = (None, 0);
    let pairs = head.flatten().filter(|rec| rec.tag == g::PAIR);
    for (name, value) in pairs.filter_map(|rec| rec.pair().ok()) {
        let text = std::str::from_utf8(value).ok();
        if name.eq_ignore_ascii_case(PROOF_FIELD) {
            (proof, proof_lines) = (text, proof_lines + 1);
        } else if name.eq_ignore_ascii_case("authorization") {
            match text.and_then(|t| t.split_once(' ')) {
                Some((scheme, token)) if scheme.eq_ignore_ascii_case(SCHEME) => {
                    (dpop, dpop_lines) = (Some(token.trim()), dpop_lines + 1);
                }
                // A bearer, another scheme or none: still a credential beside a DPoP presentation.
                scheme => {
                    other_lines += 1;
                    let bearer = scheme.filter(|(s, _)| s.eq_ignore_ascii_case("Bearer"));
                    bound_bearer |= bearer.is_some_and(|(_, token)| bound(token));
                }
            }
        } else if carriers.iter().any(|c| c.eq_ignore_ascii_case(name)) {
            other_lines += 1;
            bound_bearer |= text.is_some_and(bound);
        }
    }
    match (dpop, proof) {
        (None, _) if bound_bearer => Err(BOUND_BEARER),
        (None, _) => Ok(None),
        (Some(token), _) if dpop_lines > 1 || other_lines > 0 || token.is_empty() => Err(BAD_TOKEN),
        (Some(token), Some(proof)) if proof_lines == 1 => Ok(Some((token, proof))),
        _ => Err(BAD_PROOF),
    }
}

impl Issuer {
    busbar_engine::impl_one! {
        /// What this issuer asserts about `issued` (its access token `token`), live here; `bound`: proven (VF_BOUND).
        pub(super) fn verified(&self, issued: &IssuedToken, token: &str, bound: bool) -> VerifiedToken { let cid = issued.client_id.as_str().to_owned(); let aud = || CompactJws::parse(token).ok().and_then(|jws| jws.claim_str("aud").map(str::to_owned)); VerifiedToken { subject: issued.subject.clone().unwrap_or_else(|| cid.clone()), client_id: cid, scopes: issued.scope.iter().map(|s| s.as_str().to_owned()).collect(), audience: issued.resource.first().cloned().or_else(aud), issuer: self.origin.clone(), bound } }
        /// Whether `token` names this issuer (`iss`, unverified: a forged one is not held here, so it is refused).
        fn issued_here(&self, token: &str) -> bool { CompactJws::parse(token).is_ok_and(|jws| jws.claim_str("iss") == Some(self.origin.as_str())) }
    }

    /// rc1's `judge` of a DPoP presentation of `token` with `proof`, for `method` at `path`, in RFC 9449 s4.3's order.
    async fn prove(
        &self,
        method: &str,
        path: &str,
        (token, proof): (&str, &str),
    ) -> Result<VerifiedToken, &'static [u8]> {
        // rc1's `dpop_verifiers`: the asymmetric algorithms a proof is verified under.
        static VERIFIERS: OnceLock<JwsVerifiers> = OnceLock::new();
        let verifiers = VERIFIERS.get_or_init(|| {
            let mut set = JwsVerifiers::new();
            set.install(Arc::new(Es256Verifier));
            set.install(Arc::new(Ps256Verifier));
            set
        });
        // `htu`: the origin of public_url and the path as received (rc1's `received_at`).
        let origin = self.origin.as_str();
        let at = origin.find("://").map_or(0, |at| at + 3);
        let end = origin[at..].find('/').map_or(origin.len(), |end| at + end);
        let htu = format!("{}{path}", &origin[..end]);
        let store = self.server.store();
        let now = store.clock().await.unwrap_or_else(|_| SystemTime::now());
        let verified = verify_proof(&Facade, verifiers, proof, method, &htu, now);
        let verified = verified.map_err(|_| BAD_PROOF)?;
        let ath =
            busbar_plugin_sdk::codec::base64url_encode(&busbar_crypto::sha256(token.as_bytes()));
        if !CompactJws::parse(proof).is_ok_and(|jws| jws.claim_str("ath") == Some(ath.as_str())) {
            return Err(BAD_PROOF);
        }
        let held = self.server.introspect(token).await.ok().flatten();
        let issued = held.filter(|issued| issued.jkt.as_deref() == Some(verified.jkt.as_str()));
        let issued = issued.ok_or(BAD_TOKEN)?;
        // rc1's resource claim, `dpop-resource:<jkt>:<jti>`, until the proof's `iat` leaves the window.
        let claim = format!("dpop-resource:{}:{}", verified.jkt, verified.jti);
        match store.claim_replay_id(&claim, verified.replay_until).await {
            Ok(true) => Ok(self.verified(&issued, token, true)),
            _ => Err(BAD_PROOF),
        }
    }
}

impl SenderConstraint for Issuer {
    fn constraint<'a>(&'a self, method: &'a str, path: &'a str, head: Records<'a>) -> Reading<'a> {
        Box::pin(async move {
            let proven = match read(head) {
                Ok(None) => return Constraint::Unbound,
                // Another issuer's token: the chain judges it (a member that declares its proof carrier verifies it).
                Ok(Some((token, _))) if !self.issued_here(token) => return Constraint::Unbound,
                Ok(Some(presented)) => self.prove(method, path, presented).await,
                Err(challenge) => Err(challenge),
            };
            proven.map_or_else(Constraint::Refused, Constraint::Proven)
        })
    }
}

/// The door of a deployment whose issuer serves nothing: it answers no path and verifies no proof.
#[derive(Debug)]
struct Dormant;

impl Door for Dormant {}

impl SenderConstraint for Dormant {
    fn constraint<'a>(&'a self, _: &'a str, _: &'a str, head: Records<'a>) -> Reading<'a> {
        // A DPoP presentation is the chain's to judge; a bound bearer, or a presentation that is never admitted, is not.
        let unbound = read(head).is_ok();
        let held = if unbound {
            Constraint::Unbound
        } else {
            Constraint::Refused(UNVERIFIABLE)
        };
        Box::pin(std::future::ready(held))
    }
}

/// The data listener's door: the issuer while it serves, else `Dormant`. Either way the proof field is withheld
/// from every upstream: once a proof is judged it is spent, and nothing downstream of Authenticate is lent it.
pub fn door(issuer: Option<Arc<Issuer>>) -> Arc<dyn Door> {
    let mut withheld = CARRIERS.write().unwrap_or_else(PoisonError::into_inner);
    if !withheld.iter().any(|c| c == PROOF_FIELD) {
        withheld.push(PROOF_FIELD.to_owned());
    }
    issuer.map_or_else(
        || Arc::new(Dormant) as Arc<dyn Door>,
        |issuer| issuer as Arc<dyn Door>,
    )
}
