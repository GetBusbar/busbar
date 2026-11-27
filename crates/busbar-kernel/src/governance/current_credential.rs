// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Retained signed credential authority for later checks against current hydrated policy.
//! This is credential evidence only; the auth owner must bind it to the original request.
//!
//! Two credentials verify here, dispatched on the prefix: a stored key's `bbk_` token and a
//! delegated `bbd_` token (A2 v2, design section 5). A delegate is never a key row: it stands on
//! its ROOT stored key's live row (the same standing policy, with the token's generation), and the
//! unit carries an EFFECTIVE key built in memory from that row: the token's scopes kept only where
//! the root's current grant still permits them, expiry the earlier of row and token, no admin
//! grant. Id, group, labels and binding stay the root's, so the root's spend chain, holds,
//! revocation and narrowing act on the delegate with no state of its own.
//! [`VerifiedKeyAuthority::current_key`] rebuilds the effective key from the current row; it never
//! hands a delegated unit the root's own row.

use super::delegate_token::{DelegateClaims, DELEGATE_TOKEN_PREFIX};
use super::revocation::RevocationSync;
use super::signing::{AudienceRule, TokenClaims, VerifiedToken};
use super::{GovState, VirtualKey};
use crate::plane_grants::grant::Grants;
use busbar_contract::records::ScopeRef;
use std::sync::Arc;

/// The actual branch that refused the retained credential. These are cached local verdicts,
/// not backend failures; no refresh or verifier invocation runs while checking current standing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CurrentCredentialRefusal {
    ForeignAuthority,
    /// No signing material is configured. Existing token refusal calls this credential_invalid,
    /// not a backend outage or a verifier that failed to produce a verdict.
    SigningUnavailable,
    Expired,
    AudienceMismatch,
    UntrustedSigner,
    Revoked,
    SubjectHeld,
    MissingKey,
    KeyExpired,
    DisabledKey,
    RotatedKey,
    DeletedKey,
}

impl CurrentCredentialRefusal {
    /// Use the existing native auth mapping. A foreign ownership join is an internal binding
    /// error, not an authentication judgment about a credential from this authority domain.
    pub fn auth_code(self) -> Option<u32> {
        use busbar_plugin_abi::auth::{BAD_CREDENTIAL, EXPIRED};
        match self {
            Self::ForeignAuthority => None,
            Self::Expired | Self::KeyExpired => Some(EXPIRED),
            Self::SigningUnavailable
            | Self::AudienceMismatch
            | Self::UntrustedSigner
            | Self::Revoked
            | Self::SubjectHeld
            | Self::MissingKey
            | Self::DisabledKey
            | Self::RotatedKey
            | Self::DeletedKey => Some(BAD_CREDENTIAL),
        }
    }
}

/// Which signed credential the authority was established on.
enum Proof {
    /// A stored key's `bbk_` token.
    Key(VerifiedToken),
    /// A delegated `bbd_` token over a stored root key.
    Delegate(Box<DelegateProof>),
}

/// A verified delegated token, retained.
struct DelegateProof {
    /// Shared, not copied, with every unit admitted on this authority ([`crate::host_units::UnitRecord::delegate`]).
    claims: Arc<DelegateClaims>,
    /// The root's standing claims (`sub`, `g`), built once at verify by [`root_standing_claims`]
    /// so the root row passes the stored key's standing policy unchanged.
    root: TokenClaims,
    /// The verifying key that checked the signature: a later keyset that no longer holds it under
    /// the same kid makes the proof untrusted.
    public_key: [u8; 32],
}

/// The exact signature, original key and identity-cache domain established at authentication.
/// There is no constructor from a key, subject, claims or caller-supplied verification result.
/// For a delegated token the original key is the effective key (module doc), never the root row.
pub struct VerifiedKeyAuthority {
    proof: Proof,
    original: Arc<VirtualKey>,
    domain: Arc<RevocationSync>,
}

impl VerifiedKeyAuthority {
    pub fn original_key(&self) -> &Arc<VirtualKey> {
        &self.original
    }

    /// The presented delegate's claims, when the credential is a delegated `bbd_` token; `None`
    /// for a stored key's `bbk_` token.
    pub(crate) fn delegate(&self) -> Option<&DelegateClaims> {
        match &self.proof {
            Proof::Key(_) => None,
            Proof::Delegate(delegate) => Some(&*delegate.claims),
        }
    }

    /// The root generation the verified token was signed for.
    pub(crate) fn generation(&self) -> Option<&str> {
        match &self.proof {
            Proof::Key(token) => token.claims().generation.as_deref(),
            Proof::Delegate(delegate) => delegate.root.generation.as_deref(),
        }
    }

    /// When the verified standing ends (Unix seconds): a stored key's token `exp`; a delegate's
    /// the earlier of its token `exp` and its root row's expiry, as its effective key states it
    /// (design s5), so a connection watched until then is cut when either lapses.
    pub(crate) fn expires_at(&self) -> u64 {
        match &self.proof {
            Proof::Key(token) => token.claims().exp,
            Proof::Delegate(delegate) => self
                .original
                .expires_at
                .map_or(delegate.claims.exp, |row| row.min(delegate.claims.exp)),
        }
    }

    /// The verified token's audience claim, `None` for a plain data-plane token. The delegate
    /// service reads it to check audience transitions; a unit without this authority has none.
    pub(crate) fn audience(&self) -> Option<&str> {
        match &self.proof {
            Proof::Key(token) => token.claims().aud.as_deref(),
            Proof::Delegate(delegate) => delegate.claims.a.as_deref(),
        }
    }

    /// The delegate claims a `bbd_` authority was established on; `None` for a stored key's own
    /// token. Anything that would derive further authority from the unit's key id (a ticket, a
    /// recoverable work row) reads this first: the key id names the root, whose stored row
    /// carries more than the delegate was given.
    pub(crate) fn delegate_claims(&self) -> Option<&Arc<DelegateClaims>> {
        match &self.proof {
            Proof::Key(_) => None,
            Proof::Delegate(delegate) => Some(&delegate.claims),
        }
    }

    pub(super) fn into_original_key(self) -> Arc<VirtualKey> {
        self.original
    }

    /// Preserve the exact identity-cache owner when joining the original request to money.
    pub(crate) fn belongs_to(&self, governance: &GovState) -> bool {
        Arc::ptr_eq(&self.domain, &governance.denylist)
    }

    /// Read current standing without verification, refresh, replay or monetary admission.
    /// The caller supplies the audience from its actual current route, and must separately
    /// establish the original request and current target binding before using this result.
    /// A delegate's answer is its effective key rebuilt from the root's current row.
    pub(crate) fn current_key(
        &self,
        current: &GovState,
        now: u64,
        expected_aud: Option<&str>,
    ) -> Result<Arc<VirtualKey>, CurrentCredentialRefusal> {
        if !self.belongs_to(current) {
            return Err(CurrentCredentialRefusal::ForeignAuthority);
        }
        let material = current
            .signing_material()
            .ok_or(CurrentCredentialRefusal::SigningUnavailable)?;
        match &self.proof {
            Proof::Key(token) => {
                token.check_current(&material.verifier, now, expected_aud)?;
                standing_row(current, token.claims(), now)
            }
            Proof::Delegate(delegate) => {
                delegate.check_current(&material, now, expected_aud)?;
                if current.denylist.delegate_revoked(&delegate.claims) {
                    return Err(CurrentCredentialRefusal::Revoked);
                }
                let row = standing_row(current, &delegate.root, now)?;
                Ok(Arc::new(effective_key(&row, &delegate.claims)))
            }
        }
    }
}

impl DelegateProof {
    fn check_current(
        &self,
        material: &super::SigningMaterial,
        now: u64,
        expected_aud: Option<&str>,
    ) -> Result<(), CurrentCredentialRefusal> {
        if self.claims.exp <= now {
            return Err(CurrentCredentialRefusal::Expired);
        }
        if self.claims.a.as_deref() != expected_aud {
            return Err(CurrentCredentialRefusal::AudienceMismatch);
        }
        let keyset = material
            .delegates()
            .ok_or(CurrentCredentialRefusal::SigningUnavailable)?;
        if keyset.verifying_key_bytes(&self.claims.kid) != Some(self.public_key) {
            return Err(CurrentCredentialRefusal::UntrustedSigner);
        }
        Ok(())
    }
}

/// The root row's standing for `claims`, refusing a deleted row as the stored key path does.
fn standing_row(
    current: &GovState,
    claims: &TokenClaims,
    now: u64,
) -> Result<Arc<VirtualKey>, CurrentCredentialRefusal> {
    let key = current.standing_key_cached(claims, now)?;
    if key.deleted_at.is_some() {
        return Err(CurrentCredentialRefusal::DeletedKey);
    }
    Ok(key)
}

/// The standing claims of a delegate's root: its `sub` and generation `g`, the token's `exp` and
/// `kid`, nothing else (no audience, no ticket, no mint origin). Module-private, built once per
/// verified delegate: a `bbk_` path has no way to reach it, and nothing builds a [`TokenClaims`]
/// for a stored key outside the stored key verifier.
fn root_standing_claims(claims: &DelegateClaims) -> TokenClaims {
    TokenClaims {
        sub: claims.sub.clone(),
        exp: claims.exp,
        kid: claims.kid.clone(),
        generation: claims.g.clone(),
        aud: None,
        minted_via: None,
        ticket: None,
    }
}

/// Whether the claims are admissible in this build, before any row is read: no spend ceiling on
/// the token or its chain until the ceiling is enforced at admission (A2-CEILING). A `*` scope
/// item never gets here: the keyset verifier refuses it with the claim format.
fn admissible_claims(claims: &DelegateClaims) -> bool {
    claims.c.is_none() && claims.ch.iter().all(|link| link.c.is_none())
}

/// The effective key of a delegate over the root's current `row`. Deny by default: a token
/// `(kind, item)` is kept only when the row's own grant ([`Grants::permits`]) reaches it, so a kind
/// the token does not name reaches nothing, a row whose list states nothing (or a mixed `*` list)
/// passes nothing on, and the result is always a stated list (`Some`, possibly empty).
fn effective_key(row: &VirtualKey, claims: &DelegateClaims) -> VirtualKey {
    let grants = Grants::of(row);
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "bounded by the token's scope list, capped at verify by MAX_DELEGATE_TOKEN_BYTES and narrowed to the root row's configured grants: the effective key owns allowed_scopes"
        )
    )]
    let allowed: Vec<ScopeRef> = claims
        .sc
        .iter()
        .flat_map(|(kind, items)| {
            items
                .iter()
                .filter(move |item| grants.permits(kind, item))
                .map(move |item| ScopeRef {
                    kind: kind.clone(),
                    value: item.clone(),
                })
        })
        .collect();
    let mut key = row.clone();
    key.allowed_scopes = Some(allowed);
    key.expires_at = Some(row.expires_at.map_or(claims.exp, |at| at.min(claims.exp)));
    key.admin = None;
    key
}

/// A delegated unit's key as it stands now, from `live`: what the registry answers today for the
/// unit's key id, which is the ROOT's row. That row is never the unit's answer: it carries more
/// than the delegate was given. The answer is the effective key rebuilt over it (narrowing,
/// expiry `min(row, exp)` and no admin, as at verify), and `None` when the row is no longer the
/// root the token names: another key id, or a binding generation other than the token's `g` (the
/// root was rotated), or the token expired at `now`. Liveness of the row itself (present, enabled,
/// unexpired) is the caller's re-resolution, which produced `live`.
pub(crate) fn delegate_standing(
    live: &VirtualKey,
    claims: &DelegateClaims,
    now: u64,
) -> Option<VirtualKey> {
    (claims.exp > now
        && live.id == claims.sub
        && super::generation_matches(&live.generation_hash, claims.g.as_deref()))
    .then(|| effective_key(live, claims))
}

impl GovState {
    /// Execute the existing signed verification and standing policy once, retaining its proof.
    /// The returned original key is the one to install in the original request admission: the
    /// stored row for a `bbk_` token, the effective key for a `bbd_` delegate.
    pub fn verify_token_authority(
        &self,
        token: &str,
        now: u64,
        expected_aud: Option<&str>,
    ) -> Option<VerifiedKeyAuthority> {
        self.verify_token_authority_for(token, now, AudienceRule::Exact(expected_aud))
    }

    /// [`Self::verify_token_authority`] under an audience rule, for a `bbk_` and a `bbd_` token
    /// alike. Only the delegate surface verifies with [`AudienceRule::Protected`].
    pub fn verify_token_authority_for(
        &self,
        token: &str,
        now: u64,
        rule: AudienceRule<'_>,
    ) -> Option<VerifiedKeyAuthority> {
        if token.starts_with(DELEGATE_TOKEN_PREFIX) {
            return self.verify_delegate_authority(token, now, rule);
        }
        let material = self.signing_material()?;
        let token = match material.verifier.verify_retained(token, now, rule) {
            Ok(token) => token,
            Err(error) => {
                tracing::debug!(reason = %error, "signed-token verify rejected");
                return None;
            }
        };
        let original = self.standing_key(token.claims(), now)?;
        Some(VerifiedKeyAuthority {
            proof: Proof::Key(token),
            original,
            domain: Arc::clone(&self.denylist),
        })
    }

    /// The delegate path: the delegate verifier (signature, `exp`, audience against the route's),
    /// the admissible-claims rule, the revoked-token hook, the root row through the stored key's
    /// standing policy with the token's generation, then the effective key. All in memory: no
    /// store read, so a token minted on any node of the fleet is admitted here at once.
    fn verify_delegate_authority(
        &self,
        token: &str,
        now: u64,
        rule: AudienceRule<'_>,
    ) -> Option<VerifiedKeyAuthority> {
        let material = self.signing_material()?;
        let keyset = material.delegates()?;
        let claims = match keyset.verify_for(token, now, rule) {
            Ok(claims) => claims,
            Err(error) => {
                tracing::debug!(reason = %error, "delegated-token verify rejected");
                return None;
            }
        };
        if !admissible_claims(&claims) {
            tracing::debug!(sub = %claims.sub, "delegated-token rejected: claims not admissible");
            return None;
        }
        if self.denylist.delegate_revoked(&claims) {
            tracing::debug!(sub = %claims.sub, "delegated-token rejected: token id revoked");
            return None;
        }
        let public_key = keyset.verifying_key_bytes(&claims.kid)?;
        let root = root_standing_claims(&claims);
        self.prepare_current_credentials(now);
        let row = standing_row(self, &root, now).ok()?;
        let original = Arc::new(effective_key(&row, &claims));
        Some(VerifiedKeyAuthority {
            proof: Proof::Delegate(Box::new(DelegateProof {
                claims: Arc::new(claims),
                root,
                public_key,
            })),
            original,
            domain: Arc::clone(&self.denylist),
        })
    }
}
