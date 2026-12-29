// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RFC 9449 DPoP resource-server verification ([`SenderConstraint`]) before auth-chain evaluation.
//!
//! Unbound tokens pass through untouched. Bound tokens (`cnf.jkt`) presented as Bearer are refused
//! (RFC 9449 s7.2). DPoP presentations of this issuer's tokens verify the s4.3 proof and claim `jti`
//! last so rejected presentations spend nothing; spent `DPoP` headers are stripped before upstream.

use std::sync::{Arc, OnceLock};

use busbar_engine::authn::{
    carriers_snapshot, register_carriers, Constraint, Reading, SenderConstraint,
};
use busbar_engine::pipeline::{Door, VerifiedToken};
use busbar_plugin_sdk::records::{tag as g, Records};
use oauth_as::dpop::verify_proof_with_crypto as verify_proof;
use oauth_as::jwt::{CompactJws, JwsVerifiers};
use oauth_as::store::Storage as _;
use oauth_as::token::IssuedToken;

use super::sign::{Es256Verifier, Facade, Ps256Verifier};
use super::Issuer;

const PROOF_FIELD: &str = "dpop";
const SCHEME: &str = "DPoP";
const BAD_PROOF: &[u8] = br#"DPoP error="invalid_dpop_proof", algs="ES256 PS256", error_description="A DPoP-bound access token needs its DPoP proof (RFC 9449), and this one did not verify.""#;
const BOUND_BEARER: &[u8] = br#"DPoP error="invalid_token", algs="ES256 PS256", error_description="This access token is DPoP-bound (cnf.jkt) and cannot be presented as a bearer token (RFC 9449 section 7.2). Present it with the DPoP scheme and a DPoP proof.""#;
const BAD_TOKEN: &[u8] = br#"DPoP error="invalid_token", algs="ES256 PS256""#;
const UNVERIFIABLE: &[u8] = br#"Bearer error="invalid_token", error_description="This deployment does not verify DPoP proofs, so a DPoP-bound or DPoP-scheme presentation cannot be accepted (RFC 9449). Present an unbound bearer token.""#;
/// No challenge: the store did not answer, so the presentation has no verdict.
const UNREAD: &[u8] = b"";

busbar_engine::impl_one! {
    /// Any `cnf.jkt` on the unverified payload marks a bearer token as DPoP-bound so malformed jkts still fail closed.
    fn bound(token: &str) -> bool { CompactJws::parse(token.trim()).is_ok_and(|jws| jws.payload.get("cnf").is_some_and(|cnf| cnf.get("jkt").is_some())) }
    /// Whether `head` carries no DPoP presentation and no DPoP-bound Bearer token (`Ok(None)` from `read`).
    pub(super) fn is_unbound(head: Records<'_>) -> bool { matches!(read(head), Ok(None)) }
}

/// Inspects `authorization`, `dpop`, and declared credential carriers: `Ok(None)` if unbound,
/// `Ok(Some((token, proof)))` for a single DPoP presentation with a single proof.
fn read(head: Records<'_>) -> Result<Option<(&str, &str)>, &'static [u8]> {
    let carriers = carriers_snapshot();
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
                // Non-DPoP credentials still count as conflicting credentials alongside a DPoP presentation.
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
        pub(super) fn verified(&self, issued: &IssuedToken, token: &str, bound: bool) -> VerifiedToken { let cid = issued.client_id.as_str().to_owned(); let aud = || CompactJws::parse(token).ok().and_then(|jws| jws.claim_str("aud").map(str::to_owned)); VerifiedToken { subject: issued.subject.clone().unwrap_or_else(|| cid.clone()), client_id: cid, scopes: issued.scope.iter().map(|s| s.as_str().to_owned()).collect(), audience: issued.resource.first().cloned().or_else(aud), issuer: self.origin.clone(), bound } }
        /// Unverified `iss` check: a forged claim is rejected during store lookup.
        fn issued_here(&self, token: &str) -> bool { CompactJws::parse(token).is_ok_and(|jws| jws.claim_str("iss") == Some(self.origin.as_str())) }
    }

    /// Verifies a DPoP presentation in RFC 9449 s4.3 order.
    async fn prove(
        &self,
        method: &str,
        path: &str,
        (token, proof): (&str, &str),
    ) -> Result<VerifiedToken, &'static [u8]> {
        static VERIFIERS: OnceLock<JwsVerifiers> = OnceLock::new();
        let verifiers = VERIFIERS.get_or_init(|| {
            let mut set = JwsVerifiers::new();
            set.install(Arc::new(Es256Verifier));
            set.install(Arc::new(Ps256Verifier));
            set
        });
        // `htu`: public_url origin combined with the received request path.
        let origin = self.origin.as_str();
        let at = origin.find("://").map_or(0, |at| at + 3);
        let end = origin[at..].find('/').map_or(origin.len(), |end| at + end);
        let htu = format!("{}{path}", &origin[..end]);
        let ath =
            busbar_plugin_sdk::codec::base64url_encode(&busbar_crypto::sha256(token.as_bytes()));
        if !CompactJws::parse(proof).is_ok_and(|jws| jws.claim_str("ath") == Some(ath.as_str())) {
            return Err(BAD_PROOF);
        }
        let store = self.server.store();
        let mut kept = store.token_at(token).await;
        if matches!(kept, Ok((_, Some(_)))) && Box::pin(self.seed()).await {
            kept = store.token_at(token).await;
        }
        let (secs, held) = kept.map_err(|_| UNREAD)?;
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        let verified = verify_proof(&Facade, verifiers, proof, method, &htu, now);
        let verified = verified.map_err(|_| BAD_PROOF)?;
        let issued = held.filter(|issued| {
            now < issued.expires_at && issued.jkt.as_deref() == Some(verified.jkt.as_str())
        });
        let issued = issued.ok_or(BAD_TOKEN)?;
        let claim = format!("dpop-resource:{}:{}", verified.jkt, verified.jti);
        match store.claim_replay_id(&claim, verified.replay_until).await {
            Ok(true) => Ok(self.verified(&issued, token, true)),
            Ok(false) => Err(BAD_PROOF),
            Err(_) => Err(UNREAD),
        }
    }
}

impl SenderConstraint for Issuer {
    fn constraint<'a>(&'a self, method: &'a str, path: &'a str, head: Records<'a>) -> Reading<'a> {
        Box::pin(async move {
            let proven = match read(head) {
                Ok(None) => return Constraint::Unbound,
                // Defer foreign-issuer DPoP tokens to the auth chain.
                Ok(Some((token, _))) if !self.issued_here(token) => return Constraint::Unbound,
                Ok(Some(presented)) => self.prove(method, path, presented).await,
                Err(challenge) => Err(challenge),
            };
            match proven {
                Ok(token) => Constraint::Proven(token),
                Err(UNREAD) => Constraint::Unavailable,
                Err(challenge) => Constraint::Refused(challenge),
            }
        })
    }
}

/// Door used when the issuer is dormant: serves no routes and refuses bound bearer tokens.
#[derive(Debug)]
struct Dormant;

impl Door for Dormant {
    busbar_engine::impl_one! {
        fn claims(&self, _path: &str) -> bool { false }
        fn unbound(&self, head: Records<'_>) -> bool { is_unbound(head) }
    }
}

impl SenderConstraint for Dormant {
    fn constraint<'a>(&'a self, _: &'a str, _: &'a str, head: Records<'a>) -> Reading<'a> {
        // Foreign DPoP presentations pass to the chain; bound bearers and malformed presentations fail closed.
        let unbound = read(head).is_ok();
        let held = if unbound {
            Constraint::Unbound
        } else {
            Constraint::Refused(UNVERIFIABLE)
        };
        Box::pin(std::future::ready(held))
    }
}

/// Returns the data-listener door (active issuer or dormant) and registers `dpop` as a stripped carrier.
pub fn door(issuer: Option<Arc<Issuer>>) -> Arc<dyn Door> {
    register_carriers(&[PROOF_FIELD]);
    issuer.map_or_else(
        || Arc::new(Dormant) as Arc<dyn Door>,
        |issuer| issuer as Arc<dyn Door>,
    )
}
