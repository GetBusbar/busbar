// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance::self_serve` off-path code (see `crate::off_path::governance`): the self-serve
//! mint and refresh. Every routine here runs once per self-serve login or refresh (the
//! `HandleProvisioner` and the `GovState::issue_self*` / `refresh_self*` control-plane mints),
//! never per proxied request. The per-request hold check (`GovState::subject_held`) stays in
//! `crate::governance`.

use std::sync::Arc;

use busbar_contract::records::{RecordStoreError, RecordStoreResult, VirtualKey};

use crate::governance::{
    binding_generation, committed_key, rendered_error, store_error, GovState, IdentityClaimKey,
    SelfMintError, SelfMintRefusal, SigningMaterial, UnnamedBinding, BINDING_MARKER_PREFIX,
    SELF_KEY_BINDING_MODE, SELF_KEY_GROUP_PREFIX, VK_ID_PREFIX,
};

/// The admin-log action of a self mint: its refusals (here) and its issued keys
/// (`crate::auth::login::self_key_minted_row`).
pub(crate) const SELF_SERVE_MINT_ACTION: &str = "self_serve.mint";

/// The admin-log action of a provider-less binding's adoption by the provider that minted through
/// it first ([`audited_adoption`]).
pub(crate) const SELF_SERVE_ADOPT_ACTION: &str = "self_serve.adopt";

/// Audit and log one adoption of a provider-less self-serve binding (a 1.5.5 upgrade whose
/// configuration named several self-minting providers) by `provider`, after it is committed: one
/// `self_serve.adopt` / applied row on the subject naming the provider, and one WARN line
/// (BUSBAR-4072). Neither names the key.
fn audited_adoption(user_sub: &str, provider: &str) {
    crate::diag_warn!(
        crate::diagnostics::SELF_KEY_BINDING_ADOPTED,
        subject = %user_sub,
        provider = %provider,
        "a self-serve key that names no identity provider (carried from 1.5.5) was adopted by the \
         provider that signed its subject in first; every other provider is now refused for it"
    );
    crate::audit::auditlog::emit_admin_hostless_now(
        SELF_SERVE_ADOPT_ACTION,
        &format!("subject:{user_sub}#provider:{provider}"),
        crate::audit_ring::OUTCOME_APPLIED,
        user_sub,
    );
}

/// Whether `key` is `user_sub`'s self-serve binding, wherever an admin moved it: a user-bound row
/// for that IdP subject, or a legacy 1.5.5 row (no `idp_subject`) in the subject's own group.
pub(crate) fn is_self_binding_of(key: &VirtualKey, user_sub: &str) -> bool {
    match key.idp_subject.as_deref() {
        Some(subject) => {
            subject == user_sub && key.binding_mode.as_deref() == Some(SELF_KEY_BINDING_MODE)
        }
        None => {
            key.group
                .as_deref()
                .and_then(|group| group.strip_prefix(SELF_KEY_GROUP_PREFIX))
                == Some(user_sub)
        }
    }
}

/// The hold a live (non-tombstoned) self binding puts on a self mint through `provider`: revoked
/// (denylisted), disabled, or minted through another identity provider. A tombstone holds
/// nothing: an admin DELETE is the reset. A legacy row with no provider (`unnamed`, see
/// [`UnnamedBinding`]) is adopted by the token exchange, never by a hosted sign-in.
pub(crate) fn hold_reason(
    key: &VirtualKey,
    denied: bool,
    provider: &str,
    unnamed: UnnamedBinding,
) -> Option<SelfMintRefusal> {
    if key.deleted_at.is_some() {
        None
    } else if denied {
        Some(SelfMintRefusal::Revoked)
    } else if !key.enabled {
        Some(SelfMintRefusal::Disabled)
    } else if another_providers(key, provider, unnamed) {
        Some(SelfMintRefusal::OtherProvider)
    } else {
        None
    }
}

/// Whether `key` is another provider's for a mint through `provider`: it names another one, or it
/// names none and this mint does not adopt an unnamed binding (a hosted sign-in: the subject text
/// alone does not say the key was this provider's).
fn another_providers(key: &VirtualKey, provider: &str, unnamed: UnnamedBinding) -> bool {
    match key.idp_provider.as_deref() {
        Some(named) => named != provider,
        None => unnamed == UnnamedBinding::Refuse,
    }
}

/// `epoch`'s decimal text, written into `digits` (20 bytes hold any `u64`): a binding's generation
/// text, borrowed from the stack instead of owned.
fn epoch_digits(digits: &mut [u8; 20], epoch: u64) -> &str {
    let mut cursor: &mut [u8] = &mut digits[..];
    let _ = std::io::Write::write_fmt(&mut cursor, format_args!("{epoch}"));
    let written = 20 - cursor.len();
    std::str::from_utf8(&digits[..written]).unwrap_or_default()
}

/// The self-serve key id of `user_sub` at `epoch` under the signing seed `seed` (see
/// `crate::governance::self_subject_id`).
pub(crate) fn self_serve_subject_id(seed: &[u8; 32], user_sub: &str, epoch: u64) -> String {
    // The epoch's decimal digits, written on the stack: the MAC input is the same text as
    // `{SELF_KEY_GROUP_PREFIX}{user_sub}#{epoch}`, fed in parts so it is never materialized.
    let mut digits = [0u8; 20];
    let epoch_text = epoch_digits(&mut digits, epoch);
    // PANIC: `seed` is the fixed 32-byte token-signing secret; no backend refuses a 32-byte
    // HMAC-SHA256 key (FIPS's floor is 14 bytes), so this cannot fail for a running node.
    let key = busbar_contract::crypto::HmacSha256Key::new(seed)
        .unwrap_or_else(|e| panic!("crypto backend refused HMAC-SHA256 under a 32-byte key: {e}"));
    let tag = key.sign_parts(&[
        SELF_KEY_GROUP_PREFIX.as_bytes(),
        user_sub.as_bytes(),
        b"#",
        epoch_text.as_bytes(),
    ]);
    format!("{VK_ID_PREFIX}{}", hex::encode(&tag[..16]))
}

impl GovState {
    /// The subject's current self-serve binding: its live (enabled, not tombstoned) row, in
    /// whatever group an admin moved it to.
    fn current_self_binding(rows: &[VirtualKey], user_sub: &str) -> Option<Arc<VirtualKey>> {
        rows.iter()
            .find(|key| {
                key.enabled && key.deleted_at.is_none() && is_self_binding_of(key, user_sub)
            })
            .cloned()
            .map(Arc::new)
    }

    fn cached_self_binding(&self, user_sub: &str) -> Option<Arc<VirtualKey>> {
        self.caches_read()
            .by_id
            .values()
            .find(|key| {
                key.enabled && key.deleted_at.is_none() && is_self_binding_of(key, user_sub)
            })
            .cloned()
    }

    /// Re-read the durable row `id` under its key claim. A row that changed into a hold while the
    /// caller waited (an admin disable or revoke racing the login) answers that hold, never a
    /// store error; a row that stopped being the subject's binding asks for a retry.
    async fn read_self_binding(
        &self,
        id: &str,
        user_sub: &str,
        provider: &str,
        unnamed: UnnamedBinding,
    ) -> Result<Arc<VirtualKey>, SelfMintError> {
        let identity = self.core_store()?.identity();
        let Some(key) = identity
            .get_key(id)
            .await?
            .filter(|k| k.deleted_at.is_none() && is_self_binding_of(k, user_sub))
        else {
            return Err(
                RecordStoreError("self-serve binding changed; retry the request".into()).into(),
            );
        };
        let denied = identity.is_denied(id).await?;
        if denied {
            self.refresh_order.patch(|| self.denylist.insert(id));
        }
        if let Some(reason) = hold_reason(&key, denied, provider, unnamed) {
            return Err(self.refuse_self_mint(user_sub, provider, reason, Some(id)));
        }
        Ok(Arc::new(key))
    }

    /// The hold on `user_sub`, if any, and the key that carries it. A self mint never re-enables a
    /// key, never routes around a held key with a fresh one, and never hands one provider's key
    /// to another: every hold is the admin's (or another provider's) to clear, never the user's.
    async fn self_mint_refusal(
        &self,
        user_sub: &str,
        provider: &str,
        unnamed: UnnamedBinding,
        rows: &[VirtualKey],
    ) -> RecordStoreResult<Option<(SelfMintRefusal, Option<String>)>> {
        if self.subject_held(user_sub) {
            return Ok(Some((SelfMintRefusal::Held, None)));
        }
        let identity = self.core_store()?.identity();
        let mut found: Option<(SelfMintRefusal, String)> = None;
        for key in rows
            .iter()
            .filter(|k| k.deleted_at.is_none() && is_self_binding_of(k, user_sub))
        {
            let denied = self.denylist.contains(&key.id) || identity.is_denied(&key.id).await?;
            if let Some(reason) = hold_reason(key, denied, provider, unnamed) {
                if found
                    .as_ref()
                    .is_none_or(|(held, _)| reason.precedence() > held.precedence())
                {
                    found = Some((reason, key.id.clone()));
                }
            }
        }
        Ok(found.map(|(reason, id)| (reason, Some(id))))
    }

    /// Diagnose, audit and type one refusal. Every refusal of a self mint goes through here.
    fn refuse_self_mint(
        &self,
        user_sub: &str,
        provider: &str,
        reason: SelfMintRefusal,
        key_id: Option<&str>,
    ) -> SelfMintError {
        crate::diag_debug!(
            crate::diagnostics::SELF_MINT_HELD,
            subject = %user_sub,
            key_id = key_id.unwrap_or("-"),
            reason = reason.token(),
            provider = %provider,
            "self-serve mint refused: the subject's key is on hold"
        );
        let resource = crate::cold::governance::runtime::self_serve_held_resource(
            key_id,
            user_sub,
            reason.token(),
        );
        crate::audit::auditlog::emit_admin_hostless_now(
            SELF_SERVE_MINT_ACTION,
            &resource,
            crate::audit_ring::OUTCOME_REJECTED,
            user_sub,
        );
        SelfMintError::Refused(reason)
    }

    /// The probe derives each candidate id from a fresh borrow of `signer`'s seed: no copy of the
    /// root signing secret is held across the store reads (SA-6).
    async fn first_free_self_epoch(
        &self,
        signer: &crate::governance::signing::TokenSigner,
        user_sub: &str,
        from: u64,
    ) -> RecordStoreResult<(String, u64)> {
        const MAX_PROBES: u32 = 64;
        let mut stride = 0u64;
        for _ in 0..MAX_PROBES {
            let epoch = from.saturating_add(stride);
            let id = self_serve_subject_id(signer.secret_bytes(), user_sub, epoch);

            let identity = self.core_store()?.identity();
            // Any existing row is occupied: a self mint only ever writes a never-used id, so it
            // can neither re-enable a disabled row nor write a generation back over a rotated one.
            let unavailable =
                identity.get_key(&id).await?.is_some() || identity.is_denied(&id).await?;
            if !unavailable {
                return Ok((id, epoch));
            }
            stride = if stride == 0 {
                1
            } else {
                stride.saturating_mul(2)
            };
        }
        Err(rendered_error(
            RecordStoreError::from,
            format_args!(
                "self-serve binding: {MAX_PROBES} probes from epoch {from} all landed on existing \
                 rows; refusing to write over a key id already in use"
            ),
        ))
    }

    async fn write_self_binding(
        &self,
        material: &SigningMaterial,
        user_sub: &str,
        provider: &str,
        allowed_scopes: Option<Vec<busbar_contract::records::ScopeRef>>,
        epoch: u64,
        exp: u64,
        now: u64,
        previous: Option<&VirtualKey>,
    ) -> RecordStoreResult<(VirtualKey, String)> {
        let (id, epoch) = self
            .first_free_self_epoch(&material.signer, user_sub, epoch)
            .await?;
        let mut digits = [0u8; 20];
        let generation = epoch_digits(&mut digits, epoch);
        let binding = VirtualKey {
            id: id.clone(),
            generation_hash: format!("{BINDING_MARKER_PREFIX}{id}:{generation}"),
            name: format!("self-serve key ({user_sub})"),

            allowed_scopes,
            enabled: true,
            created_at: now,
            // A refresh keeps the group an admin moved the key to.
            group: previous.map_or_else(
                || Some(format!("{SELF_KEY_GROUP_PREFIX}{user_sub}")),
                |previous| previous.group.clone(),
            ),

            labels: std::collections::BTreeMap::new(),
            expires_at: None,
            deleted_at: None,
            revision: 0,

            idp_subject: Some(user_sub.to_owned()),
            binding_mode: Some(SELF_KEY_BINDING_MODE.to_owned()),

            idp_provider: Some(provider.to_owned()),
            ..Default::default()
        };
        // Claim the one or two key ids in ascending order (the shared lock order), each once.
        let (first, second) = match previous.map(|previous| previous.id.as_str()) {
            Some(other) if other < id.as_str() => (other, Some(id.as_str())),
            Some(other) if other > id.as_str() => (id.as_str(), Some(other)),
            _ => (id.as_str(), None),
        };
        let _first_claim = self.identity_key_guard(first).await;
        let _second_claim = match second {
            Some(second) => Some(self.identity_key_guard(second).await),
            None => None,
        };
        let identity = self.core_store()?.identity();
        let commit = match previous {
            Some(previous) => {
                if identity.is_denied(&previous.id).await? {
                    return Err(RecordStoreError("self binding is revoked".into()));
                }
                identity.replace_key(previous, &binding).await?
            }
            None => {
                // A fresh binding goes only to a never-used id; the CAS on `None` holds that.
                if identity.get_key(&binding.id).await?.is_some() {
                    return Err(RecordStoreError(
                        "self binding changed; retry the request".into(),
                    ));
                }
                identity.compare_self_key(None, &binding).await?
            }
        };
        let binding = committed_key(&commit, &id)?;
        self.publish_identity(commit);
        let token = material.signer.mint(&id, exp, Some(generation));
        Ok((binding, token))
    }

    pub async fn issue_self(
        &self,
        user_sub: &str,
        provider: &str,
        allowed_sets: Option<Vec<String>>,
        exp: u64,
        now: u64,
    ) -> Result<(VirtualKey, String), SelfMintError> {
        let scopes = crate::off_path::governance::state::member_set_scopes(allowed_sets);
        self.issue_self_scoped(user_sub, provider, UnnamedBinding::Adopt, scopes, exp, now)
            .await
    }

    pub async fn issue_self_scoped(
        &self,
        user_sub: &str,
        provider: &str,
        unnamed: UnnamedBinding,
        allowed_scopes: Option<Vec<busbar_contract::records::ScopeRef>>,
        exp: u64,
        now: u64,
    ) -> Result<(VirtualKey, String), SelfMintError> {
        let Some(material) = self.signing_material() else {
            return Err(store_error(
                "signed-token minting is unavailable: no signing key is configured",
            )
            .into());
        };

        let _mint = self
            .identity_claim(IdentityClaimKey::Subject(user_sub.into()))
            .await;
        let rows = self.core_store()?.identity().self_keys(user_sub).await?;
        if let Some((reason, key_id)) = self
            .self_mint_refusal(user_sub, provider, unnamed, &rows)
            .await?
        {
            return Err(self.refuse_self_mint(user_sub, provider, reason, key_id.as_deref()));
        }
        // A locally observed enabled binding is an expectation, not permission
        // to treat an unseen durable disable as a fresh login. Re-read it under
        // the key claim before updating scopes or issuing a token.
        let existing = self
            .cached_self_binding(user_sub)
            .or_else(|| Self::current_self_binding(&rows, user_sub));
        match existing {
            Some(existing) => {
                let _key = self.identity_key_guard(&existing.id).await;
                let existing = self
                    .read_self_binding(&existing.id, user_sub, provider, unnamed)
                    .await?;
                let new_scopes = allowed_scopes;

                let adopt = existing.idp_provider.is_none();
                if new_scopes != existing.allowed_scopes || adopt {
                    let mut updated = (*existing).clone();
                    updated.allowed_scopes = new_scopes;
                    updated.idp_provider = Some(provider.to_owned());
                    let commit = self
                        .core_store()?
                        .identity()
                        .compare_self_key(Some(existing.as_ref()), &updated)
                        .await?;
                    let updated = committed_key(&commit, &updated.id)?;
                    self.publish_identity(commit);
                    if adopt {
                        audited_adoption(user_sub, provider);
                    }
                    let generation = binding_generation(&updated.generation_hash);
                    let token = material.signer.mint(&updated.id, exp, generation);
                    Ok((updated, token))
                } else {
                    // Nothing changed: the cache takes the row just re-read, shared, not a copy.
                    self.publish_unchanged_key(Arc::clone(&existing));
                    let generation = binding_generation(&existing.generation_hash);
                    let token = material.signer.mint(&existing.id, exp, generation);
                    Ok(((*existing).clone(), token))
                }
            }
            None => {
                let out = self
                    .write_self_binding(
                        &material,
                        user_sub,
                        provider,
                        allowed_scopes,
                        0,
                        exp,
                        now,
                        None,
                    )
                    .await?;
                Ok(out)
            }
        }
    }

    pub async fn refresh_self(
        &self,
        user_sub: &str,
        provider: &str,
        allowed_sets: Option<Vec<String>>,
        exp: u64,
        now: u64,
    ) -> Result<(VirtualKey, String), SelfMintError> {
        let scopes = crate::off_path::governance::state::member_set_scopes(allowed_sets);
        self.refresh_self_scoped(user_sub, provider, UnnamedBinding::Adopt, scopes, exp, now)
            .await
    }

    pub async fn refresh_self_scoped(
        &self,
        user_sub: &str,
        provider: &str,
        unnamed: UnnamedBinding,
        allowed_scopes: Option<Vec<busbar_contract::records::ScopeRef>>,
        exp: u64,
        now: u64,
    ) -> Result<(VirtualKey, String), SelfMintError> {
        let Some(material) = self.signing_material() else {
            return Err(store_error(
                "signed-token minting is unavailable: no signing key is configured",
            )
            .into());
        };

        let _mint = self
            .identity_claim(IdentityClaimKey::Subject(user_sub.into()))
            .await;
        let rows = self.core_store()?.identity().self_keys(user_sub).await?;
        if let Some((reason, key_id)) = self
            .self_mint_refusal(user_sub, provider, unnamed, &rows)
            .await?
        {
            return Err(self.refuse_self_mint(user_sub, provider, reason, key_id.as_deref()));
        }
        let previous = match Self::current_self_binding(&rows, user_sub) {
            Some(existing) => Some(
                self.read_self_binding(&existing.id, user_sub, provider, unnamed)
                    .await?,
            ),
            None => None,
        };
        // A refresh over a binding that names no provider stamps this one on it: an adoption.
        let adopt = previous
            .as_ref()
            .is_some_and(|previous| previous.idp_provider.is_none());
        let epoch = previous
            .as_ref()
            .map(|key| {
                binding_generation(&key.generation_hash)
                    .and_then(|generation| generation.parse::<u64>().ok())
                    .unwrap_or(0)
                    .saturating_add(1)
            })
            .unwrap_or(0);
        let out = self
            .write_self_binding(
                &material,
                user_sub,
                provider,
                allowed_scopes,
                epoch,
                exp,
                now,
                previous.as_deref(),
            )
            .await?;
        if adopt {
            audited_adoption(user_sub, provider);
        }
        Ok(out)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod limit_bounds {
    use super::*;
    use crate::governance::signing::{TokenSigner, DEFAULT_KID};

    const SEED: [u8; 32] = [9; 32];

    async fn gov() -> Arc<GovState> {
        Arc::new(
            GovState::new_with_core(
                crate::real_store::core().await,
                None,
                Some(TokenSigner::from_secret_bytes(&SEED, DEFAULT_KID)),
            )
            .await
            .expect("gov constructs"),
        )
    }

    /// The epochs the probe asks, in order: `from`, then `from + 1`, `+ 2`, `+ 4`, ... doubling.
    fn probe_epochs(from: u64, probes: usize) -> Vec<u64> {
        let mut stride = 0u64;
        let mut epochs = Vec::new();
        for _ in 0..probes {
            epochs.push(from.saturating_add(stride));
            stride = if stride == 0 {
                1
            } else {
                stride.saturating_mul(2)
            };
        }
        epochs
    }

    /// A row that is not `user_sub`'s binding sits on the id the probe derives for `epoch`.
    async fn occupy(gov: &GovState, user_sub: &str, epoch: u64) {
        let id = self_serve_subject_id(&SEED, user_sub, epoch);
        let row = VirtualKey {
            id,
            name: format!("occupant at epoch {epoch}"),
            generation_hash: format!("occupant-{epoch}"),
            ..Default::default()
        };
        gov.core_store()
            .unwrap()
            .identity()
            .put_key(&row)
            .await
            .expect("an occupying row");
    }

    #[tokio::test]
    async fn max_probes_holds_at_its_boundary() {
        // 64 probes, every one landing on an existing row: the mint is refused.
        let gov = gov().await;
        let user = "probe-all-held";
        for epoch in probe_epochs(0, 64) {
            occupy(&gov, user, epoch).await;
        }
        let refused = gov
            .issue_self(user, "corp", None, 5000, 1000)
            .await
            .expect_err("64 occupied probes refuse the mint");
        let text = format!("{refused:?}");
        assert!(
            text.contains("64 probes from epoch 0 all landed on existing rows"),
            "{text}"
        );
        // The 64th probe free (the first 63 occupied): the mint lands on it.
        let user = "probe-last-free";
        for epoch in probe_epochs(0, 63) {
            occupy(&gov, user, epoch).await;
        }
        let (binding, _token) = gov
            .issue_self(user, "corp", None, 5000, 1000)
            .await
            .expect("the 64th probe is free");
        assert_eq!(
            binding.id,
            self_serve_subject_id(&SEED, user, probe_epochs(0, 64)[63])
        );
    }
}
