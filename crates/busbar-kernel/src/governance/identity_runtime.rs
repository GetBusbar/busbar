// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native identity claims and confirmed, revision-ordered cache publication.
use super::*;
use crate::governance::persistence::identity::{IdentityCommit, IdentitySnapshot};
use crate::persistence::facade::CoreStore;

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub enum IdentityClaimKey {
    Subject(String),
    Key(String),
    MintOwner(String),
    Credential(String),
}
pub type IdentityMutationGuard<'a> = claims::AsyncClaim<'a, IdentityClaimKey>;

impl GovState {
    pub(crate) async fn identity_claim(&self, key: IdentityClaimKey) -> IdentityMutationGuard<'_> {
        if let Some(guard) = self.identity_claims.try_claim(key.clone()) {
            return guard;
        }
        #[cfg(test)]
        if let Some(observer) = self.identity_wait_observer.lock().unwrap().as_ref() {
            observer.store(true, std::sync::atomic::Ordering::Release);
        }
        self.identity_claims.claim_async(key).await
    }
    pub async fn identity_key_guard(&self, id: &str) -> IdentityMutationGuard<'_> {
        self.identity_claim(IdentityClaimKey::Key(id.into())).await
    }
    pub async fn identity_mint_guard(&self, minter: &str) -> IdentityMutationGuard<'_> {
        self.identity_claim(IdentityClaimKey::MintOwner(minter.into()))
            .await
    }
    #[cfg(test)]
    pub(crate) fn observe_identity_mutation_wait(&self) -> Arc<std::sync::atomic::AtomicBool> {
        let observer = Arc::new(std::sync::atomic::AtomicBool::new(false));
        *self.identity_wait_observer.lock().unwrap() = Some(observer.clone());
        observer
    }
    /// `_operator_secret` is unused since the operator-credential migration design: the operator credential lives in the admitted
    /// operator row, never in governance. The parameter is removed after 1.6.0 with the six pinned repos.
    pub fn new_with_core(
        core: Arc<CoreStore>,
        _operator_secret: Option<String>,
        signer: Option<crate::governance::signing::TokenSigner>,
    ) -> impl std::future::Future<Output = RecordStoreResult<Self>> {
        Self::new_with_signing_keys(core, signer.map(super::SigningKeys::from))
    }

    /// [`Self::new_with_core`] with the resolved `auth.signing_key` and its
    /// `auth.signing_keys_verify_only` secrets: the boot path, so a delegate signed under a
    /// verify-only key verifies from the first request.
    pub async fn new_with_signing_keys(
        core: Arc<CoreStore>,
        keys: Option<super::SigningKeys>,
    ) -> RecordStoreResult<Self> {
        core.register_claim_scope(crate::auth::AUTH_REPLAY_OWNER, crate::auth::AUTH_REPLAY)
            .map_err(|error| {
                rendered_error(
                    RecordStoreError::from,
                    format_args!("auth replay maintenance scope: {error:?}"),
                )
            })?;
        core.identity().settle_pending().await?;
        let mut snapshot = core.identity().snapshot().await?;
        // The snapshot read its denied subjects straight into the set the revocation list keeps.
        let denied = std::mem::take(&mut snapshot.denied);
        // And its unexpired revoked delegated-token ids, seeded into the revoked-token set below.
        let revoked_tokens = std::mem::take(&mut snapshot.revoked_tokens);
        // The build's one reading, taken after the snapshot's read: the cache's credential
        // liveness, the denylist's wall stamp and its monotonic origin.
        let built = crate::store::Stamp::now();
        let caches = Arc::new(RwLock::new(cache_snapshot(
            snapshot,
            built.wall_ns / 1_000_000_000,
        )));
        let order = Arc::new(CacheOrder::default());
        let denylist = revocation::RevocationSync::native(
            core.clone(),
            denied,
            built.wall_ns / 1_000_000_000,
            built.mono_ns,
            caches.clone(),
            order.clone(),
        );
        for id in &revoked_tokens {
            denylist.insert_token(id);
        }
        // A node that serves no request still re-reads a peer's revokes once a window. A set that
        // cannot be kept fresh is not served: the build is refused, with the refresher's reason.
        crate::refresh::keep(
            Arc::downgrade(&denylist) as std::sync::Weak<dyn crate::refresh::Refreshable>,
            // The same build reading: its monotonic origin, as the refresher's Instant.
            busbar_contract::mono_instant::instant_at(built.mono_ns)
                + std::time::Duration::from_secs(crate::governance::REVOCATION_SYNC_TTL_SECS),
        )
        .map_err(|why| RecordStoreError(why.into()))?;
        Self::from_identity_cache(core, keys, caches, order, denylist)
    }
    pub async fn refresh_async(&self) -> RecordStoreResult<()> {
        crate::off_path::governance::state::reload_native(
            self.core_store()?,
            &self.caches,
            &self.refresh_order,
            &self.denylist,
        )
        .await
    }
    pub async fn all_keys_async(&self) -> RecordStoreResult<Vec<VirtualKey>> {
        self.core.identity().list_keys().await
    }

    /// Publish one exact live row the caller already holds shared, when a re-read under the key
    /// claim found nothing to change: the cache effect of a commit that carries only that row
    /// (no credentials, no denials), without copying the row or building a commit around it.
    pub(crate) fn publish_unchanged_key(&self, key: Arc<VirtualKey>) {
        self.refresh_order.patch(|| {
            let mut cache = self.caches_write();
            cache.revision = cache.revision.max(key.revision);
            if admit_key_row(&mut cache, &key) {
                install_live_key(&mut cache, key);
            }
        });
    }

    pub async fn mint_signed_async(
        &self,
        spec: NewKeySpec,
        exp: u64,
        now: u64,
    ) -> Result<(VirtualKey, Secret<String>), MintError> {
        let claim = self
            .identity_mint_guard(spec.minted_by.as_deref().unwrap_or(""))
            .await;
        self.mint_signed_claimed_async(spec, exp, now, &claim).await
    }
    pub async fn mint_signed_claimed_async(
        &self,
        spec: NewKeySpec,
        exp: u64,
        now: u64,
        _claim: &IdentityMutationGuard<'_>,
    ) -> Result<(VirtualKey, Secret<String>), MintError> {
        self.mint_signed_scoped_async(spec, exp, now, None).await
    }
    pub async fn mint_signed_for_audience_async(
        &self,
        spec: NewKeySpec,
        exp: u64,
        now: u64,
        audience: &str,
    ) -> Result<(VirtualKey, Secret<String>), MintError> {
        let claim = self
            .identity_mint_guard(spec.minted_by.as_deref().unwrap_or(""))
            .await;
        self.mint_signed_for_audience_claimed_async(spec, exp, now, audience, &claim)
            .await
    }
    pub async fn mint_signed_for_audience_claimed_async(
        &self,
        spec: NewKeySpec,
        exp: u64,
        now: u64,
        audience: &str,
        _claim: &IdentityMutationGuard<'_>,
    ) -> Result<(VirtualKey, Secret<String>), MintError> {
        if audience.trim().is_empty() {
            return Err(RecordStoreError("audience must be a nonempty string".into()).into());
        }
        self.mint_signed_scoped_async(spec, exp, now, Some(audience))
            .await
    }
    async fn mint_signed_scoped_async(
        &self,
        spec: NewKeySpec,
        exp: u64,
        now: u64,
        audience: Option<&str>,
    ) -> Result<(VirtualKey, Secret<String>), MintError> {
        let material = self.signing_material().ok_or_else(|| {
            RecordStoreError(
                "signed-token minting is unavailable: no signing key is configured".into(),
            )
        })?;
        let (mut binding, generation) =
            crate::off_path::governance::state::state_signed_binding(spec, now)?;
        // The audience is part of the key, not only of this one token: rotation re-mints for it.
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per admin key mint under the identity mutation claim, never per data request: the audience copy is the key binding's owned field, read from the admin key-create body, which the common router layer's DefaultBodyLimit caps at limits.request_body_max_bytes (router.rs apply_common_layers_for_mounts, config/limits.rs) before create_key reads it"
            )
        )]
        let owned_audience = audience.map(str::to_owned);
        binding.aud = owned_audience;
        let _key = self.identity_key_guard(&binding.id).await;
        let commit = self.core.identity().compare_key(None, &binding).await?;
        let binding = committed_key(&commit, &binding.id)?;
        self.publish_identity(commit);
        let token = match binding.aud.as_deref() {
            Some(a) => {
                material
                    .signer
                    .mint_for_audience(&binding.id, exp, Some(&generation), a, None)
            }
            None => material.signer.mint(&binding.id, exp, Some(&generation)),
        };
        Ok((binding, token.into()))
    }
    pub async fn mint_signed_with_credential_async(
        &self,
        spec: NewKeySpec,
        exp: u64,
        now: u64,
        kind: &str,
        shape: &busbar_contract::auth_calls::IssuedShape,
    ) -> Result<(VirtualKey, Secret<String>, String, Secret<String>), MintError> {
        let claim = self
            .identity_mint_guard(spec.minted_by.as_deref().unwrap_or(""))
            .await;
        self.mint_signed_with_credential_claimed_async(spec, exp, now, kind, shape, &claim)
            .await
    }
    pub async fn mint_signed_with_credential_claimed_async(
        &self,
        spec: NewKeySpec,
        exp: u64,
        now: u64,
        kind: &str,
        shape: &busbar_contract::auth_calls::IssuedShape,
        _claim: &IdentityMutationGuard<'_>,
    ) -> Result<(VirtualKey, Secret<String>, String, Secret<String>), MintError> {
        let material = self.signing_material().ok_or_else(|| {
            RecordStoreError(
                "signed-token minting is unavailable: no signing key is configured".into(),
            )
        })?;
        let keys = self
            .at_rest_keys()
            .ok_or_else(|| RecordStoreError(super::at_rest::NO_KEY_REFUSAL.into()))?;
        let (binding, generation) =
            crate::off_path::governance::state::state_signed_binding(spec, now)?;
        let _key = self.identity_key_guard(&binding.id).await;
        let (public_id, plain) = super::issue_credential(shape).store()?;
        let plain = Secret::new(plain);
        let credential = crate::off_path::governance::runtime::identity_runtime_sealed_credential(
            &keys,
            &binding.id,
            kind,
            &public_id,
            plain.expose(&crate::seal::lend()).as_bytes(),
            now,
        )?;
        let commit = self
            .core
            .identity()
            .put_key_with_credential(&binding, &credential)
            .await?;
        let binding = committed_key(&commit, &binding.id)?;
        self.publish_identity(commit);
        let token = material.signer.mint(&binding.id, exp, Some(&generation));
        Ok((binding, token.into(), public_id, plain))
    }
    pub async fn rotate_key_outcome_async(
        &self,
        id: &str,
        exp: u64,
    ) -> Result<Option<RotatedCredential>, KeyMutationError> {
        let claim = self.identity_key_guard(id).await;
        self.rotate_key_outcome_claimed_async(id, exp, &claim).await
    }
    pub async fn rotate_key_outcome_claimed_async(
        &self,
        id: &str,
        exp: u64,
        _claim: &IdentityMutationGuard<'_>,
    ) -> Result<Option<RotatedCredential>, KeyMutationError> {
        let Some(before) = self
            .core
            .identity()
            .get_key(id)
            .await?
            .filter(|key| key.deleted_at.is_none())
        else {
            return Ok(None);
        };
        let material = self.signing_material().ok_or_else(|| {
            RecordStoreError(
                "cannot rotate a signed-token key: no signing key is configured".into(),
            )
        })?;
        let (generation, generation_hash) =
            crate::off_path::governance::state::state_fresh_generation(id)?;
        let mut key = before.clone();
        key.generation_hash = generation_hash;
        key.rotated_at = Some(crate::store::now());
        key.rotation_count = key.rotation_count.saturating_add(1);
        let commit = self
            .core
            .identity()
            .compare_key(Some(&before), &key)
            .await?;
        let key = committed_key(&commit, id)?;
        self.publish_identity(commit);
        // Rotation replaces the secret, not the principal's hard expiry. Keep the
        // signed claim and returned expiry within both the key and mint-policy limits.
        let exp = key.expires_at.map_or(exp, |deadline| exp.min(deadline));
        // An audience-bound key stays bound: the rotated token is minted for the audience on the
        // row, never as a plain token an unbound mount would admit.
        let token = match key.aud.as_deref() {
            Some(aud) => material
                .signer
                .mint_for_audience(id, exp, Some(&generation), aud, None),
            None => material.signer.mint(id, exp, Some(&generation)),
        };
        Ok(Some(RotatedCredential {
            token: token.into(),
            key,
            exp,
        }))
    }
    pub async fn update_key_outcome_async(
        &self,
        id: &str,
        enabled: Option<bool>,
        group: Option<Option<String>>,
    ) -> Result<Option<VirtualKey>, KeyMutationError> {
        let claim = self.identity_key_guard(id).await;
        self.update_key_outcome_claimed_async(id, enabled, group, &claim)
            .await
    }
    pub async fn update_key_outcome_claimed_async(
        &self,
        id: &str,
        enabled: Option<bool>,
        group: Option<Option<String>>,
        claim: &IdentityMutationGuard<'_>,
    ) -> Result<Option<VirtualKey>, KeyMutationError> {
        self.edit_key_outcome_claimed_async(
            id,
            KeyEdit {
                enabled,
                group,
                ..KeyEdit::default()
            },
            claim,
        )
        .await
    }
    /// Apply one [`KeyEdit`] to the live key `id` under its identity claim, and publish it so the
    /// plane resolves the edited row at once.
    pub async fn edit_key_outcome_claimed_async(
        &self,
        id: &str,
        edit: KeyEdit,
        _claim: &IdentityMutationGuard<'_>,
    ) -> Result<Option<VirtualKey>, KeyMutationError> {
        let KeyEdit {
            enabled,
            group,
            allowed_scopes,
            labels,
            expires_at,
        } = edit;
        let Some(before) = self
            .core
            .identity()
            .get_key(id)
            .await?
            .filter(|key| key.deleted_at.is_none())
        else {
            return Ok(None);
        };
        // Revoked is terminal: nothing, an admin included, re-enables a revoked key.
        if enabled == Some(true) && self.core.identity().is_denied(id).await? {
            crate::diag_debug!(
                crate::diagnostics::REVOKED_KEY_REENABLE_REFUSED,
                key_id = %id,
                "refused to re-enable a revoked key"
            );
            return Err(KeyMutationError::Revoked { key_id: id.into() });
        }
        let mut key = before.clone();
        if let Some(enabled) = enabled {
            key.enabled = enabled;
        }
        if let Some(group) = group {
            key.group = group;
        }
        if let Some(scopes) = allowed_scopes {
            key.allowed_scopes = scopes;
        }
        if let Some(labels) = labels {
            key.labels = labels;
        }
        if let Some(expires_at) = expires_at {
            key.expires_at = expires_at;
        }
        let commit = self
            .core
            .identity()
            .compare_key(Some(&before), &key)
            .await?;
        let key = committed_key(&commit, id)?;
        self.publish_identity(commit);
        Ok(Some(key))
    }
    pub async fn delete_key_outcome_async(&self, id: &str) -> Result<(), KeyMutationError> {
        let claim = self.identity_key_guard(id).await;
        self.delete_key_outcome_claimed_async(id, &claim).await
    }
    pub async fn delete_key_outcome_claimed_async(
        &self,
        id: &str,
        claim: &IdentityMutationGuard<'_>,
    ) -> Result<(), KeyMutationError> {
        // Close admission and cut the live requests before asking their normal release path
        // to settle. Keep the delete reason on those cuts; durable revocation also refuses
        // new uses on peers while the tombstone waits for the local money owners.
        self.refresh_order.patch(|| {
            self.denylist
                .insert_cut(id, super::revocation::CutReason::Deleted)
        });
        self.revoke_claimed_async(id, "key deleted", claim).await?;
        let _correction = self.correction_claims.claim_async(id.into()).await;
        // THE SWITCH (D5, designer 1 ruling F2, one-way): no correction custody and no budget
        // flight exist, and the delete does not wait. It removes the key's STATE at once (no new
        // admission; history is never touched) and returns. The key's money cell RETIRES by the
        // entry rule: kept below while an admission charged on it lives or its last change is not
        // yet committed; let go later by the release pass and the sweep. A request still in
        // flight ends against the kept cell (refund and release once).
        let commit = self.core.identity().delete_key(id).await?;
        let revision = commit.revision;
        self.publish_identity(commit);
        self.refresh_order.patch(|| {
            let mut cache = self.caches_write();
            cache
                .key_revisions
                .entry(id.into())
                .and_modify(|held| *held = (*held).max(revision))
                .or_insert(revision);
            cache.by_id.remove(id);
            crate::off_path::governance::runtime::identity_runtime_retain_credentials(
                &mut cache.by_credential,
                |(owner, _)| owner.id != id,
            );
        });
        // The key is gone from the cache: a live connection admitted on it is cut.
        self.denylist.cut_lapsed(id);
        // Pending money custody was settled before the confirmed tombstone.
        // Only the local memo/cell is retired; historical ledgers stay durable.
        let mut cells = self.budget.write(id);
        if !cells.get(id).is_some_and(|cell| {
            // THE SWITCH: a cell changed after the flusher's committed watermark stays until
            // the release pass lets it go (RT F3).
            cell.dirty || !cell.live.idle()
        }) {
            cells.remove(id);
        }
        drop(cells);
        self.money_view.forget(id);
        Ok(())
    }
    pub async fn revoke_async(&self, id: &str, reason: &str) -> RecordStoreResult<()> {
        let claim = self.identity_key_guard(id).await;
        self.revoke_claimed_async(id, reason, &claim).await
    }
    pub async fn revoke_claimed_async(
        &self,
        id: &str,
        reason: &str,
        _claim: &IdentityMutationGuard<'_>,
    ) -> RecordStoreResult<()> {
        let identity = self.core.identity();
        let commit = identity.add_denylist(id, reason).await?;
        self.publish_identity(commit);
        self.refresh_order.patch(|| self.denylist.insert(id));
        for meta in identity.list_credentials(id).await? {
            if meta.revoked_at.is_none() {
                let commit = identity.revoke_credential(&meta.id, reason).await?;
                self.publish_identity(commit);
            }
        }
        if let Some(before) = identity
            .get_key(id)
            .await?
            .filter(|key| key.deleted_at.is_none())
        {
            let mut key = before.clone();
            key.enabled = false;
            key.generation_hash = crate::off_path::governance::state::state_fresh_generation(id)?.1;
            let commit = identity.compare_key(Some(&before), &key).await?;
            self.publish_identity(commit);
        }
        Ok(())
    }
    /// The boot's at-rest re-seal pass (SECRETS-AUDIT SA-16, ruling 2A-sec 25 Nov 11:18): the one
    /// place the plain refusal is decided, once. A keyed node whose pass completed (every legacy
    /// `v1:plain:` row re-sealed) refuses a plain row from now on (`refuse_plain_at_rest`). A pass
    /// that did not complete leaves plain accepted until the next boot, said once (BUSBAR-8024).
    /// An unkeyed node decides nothing: plain stays its form.
    ///
    /// The decision outlives the process (F3 SECAUDIT U1): a completed pass records it in the
    /// store's at-rest marker (`AtRestMarker::refuse_plain`), and every later keyed boot or reload
    /// over that store refuses plain BEFORE its pass, so a row planted while the node was down is
    /// refused, never taken for a legacy row and re-sealed. A store with no record whose credential
    /// or keyset rows are sealed (a keyed node ran over it: an older build, or the record was
    /// removed) refuses from the start too, and is recorded. Only a store holding no sealed state
    /// (the 1.5.5 upgrade, or a first keyed boot that sealed nothing before it stopped) re-seals. A
    /// marker that cannot be read refuses plain and records nothing (fail closed); a record that
    /// cannot be written is reported, and a later boot writes it.
    pub async fn boot_rewrap_credentials_async(
        &self,
        now: u64,
    ) -> RecordStoreResult<super::at_rest::Rewrap> {
        if self.at_rest_keys().is_none() {
            return self.rewrap_pass_async(now).await;
        }
        let (marker, undecided) = self.plain_refusal_before_pass(now).await;
        let pass = self.rewrap_pass_async(now).await;
        let completed = matches!(&pass, Ok(done) if done.pending == 0);
        if completed {
            self.refuse_plain_at_rest();
        }
        match &marker {
            _ if !undecided => {}
            Some(marker) if completed => {
                if let Err(error) = marker.refuse_plain(now).await {
                    plain_refusal_unwritten(&error);
                }
            }
            _ if completed => {}
            _ => crate::diagnostics::diag_warn!(
                crate::diagnostics::CREDENTIAL_AT_REST_REWRAP_PENDING,
                "the boot re-seal pass did not complete, so this node still accepts recoverable \
                 credentials stored in the clear (v1:plain) until its next boot; a boot whose pass \
                 completes refuses them (BUSBAR-8039)"
            ),
        }
        pass
    }

    /// A reload's step BEFORE it installs keys (F3 SECAUDIT U1): the store's plain refusal (and, on
    /// the process's first keyed pass, its sealed-state check) holds before the keys can open a
    /// row, exactly as at boot.
    pub async fn adopt_plain_refusal_async(&self, now: u64) {
        self.plain_refusal_before_pass(now).await;
    }

    /// The store's plain refusal, adopted before a pass (F3 SECAUDIT U1). Its record, or a marker
    /// that cannot be read, refuses plain. With no record, on the process's first keyed pass (boot,
    /// or the reload that first installs keys), a store holding sealed state refuses plain too and
    /// the record is written. The marker (`None`: a node that names no store) and whether plain is
    /// still undecided (no record, no sealed state): only then does a completed boot pass record it.
    async fn plain_refusal_before_pass(
        &self,
        now: u64,
    ) -> (Option<super::at_rest::marker::AtRestMarker>, bool) {
        // Held to the end of the decision: a concurrent caller waits for the first caller's, then
        // sees what it decided (the record, or plain already refused in memory, read failure too).
        // Marked checked only once the decision completed: a caller dropped mid-decision (a
        // cancelled reload) leaves the check to the next caller.
        let mut checked = self.keyed_pass.lock().await;
        let decided = self.plain_refusal_decided(!*checked, now).await;
        *checked = true;
        decided
    }

    /// [`Self::plain_refusal_before_pass`]'s decision, `first` on the process's first keyed pass.
    async fn plain_refusal_decided(
        &self,
        first: bool,
        now: u64,
    ) -> (Option<super::at_rest::marker::AtRestMarker>, bool) {
        if self.is_storeless() {
            return (None, true);
        }
        let marker = match super::at_rest::marker::AtRestMarker::new(self.core.clone()) {
            Ok(marker) => marker,
            Err(error) => {
                self.plain_refusal_unread(&error.into());
                return (None, false);
            }
        };
        match marker.plain_refused().await {
            Ok(false) => {}
            Ok(true) => {
                self.refuse_plain_at_rest();
                return (Some(marker), false);
            }
            Err(error) => {
                self.plain_refusal_unread(&error.into());
                return (Some(marker), false);
            }
        }
        if !first {
            return (Some(marker), true);
        }
        match self.holds_sealed_state().await {
            Ok(false) => return (Some(marker), true),
            Ok(true) => {
                self.refuse_plain_at_rest();
                crate::diagnostics::diag_warn!(
                    crate::diagnostics::CREDENTIAL_AT_REST_REWRAP_PENDING,
                    "a keyed node ran over this store before, but the at-rest marker holds no record \
                     that recoverable credentials stored in the clear are refused (an older build, \
                     or the record was removed): they are refused from now on (BUSBAR-8039) and it \
                     is recorded"
                );
                if let Err(error) = marker.refuse_plain(now).await {
                    plain_refusal_unwritten(&error);
                }
            }
            Err(error) => self.plain_refusal_unread(&error),
        }
        (Some(marker), false)
    }

    /// The plain refusal could not be read (F3 SECAUDIT U1): plain is refused for this process
    /// (fail closed), and nothing is recorded.
    fn plain_refusal_unread(&self, error: &busbar_contract::records::RecordStoreError) {
        self.refuse_plain_at_rest();
        plain_refusal_unreadable(error);
    }

    /// Whether the deployment keyset row or a credential row is sealed: a keyed node ran over this
    /// store before (F3 SECAUDIT U1). Envelopes only, nothing opened. Bounded: one keyset row read
    /// (sealed on every store a keyed node booted over), and only when it is not sealed one
    /// credential listing, scanned up to its first sealed row; at most once per process (the first
    /// keyed pass), and only when the store holds no record.
    async fn holds_sealed_state(&self) -> RecordStoreResult<bool> {
        if let Ok(keyset) = crate::persistence::boot_identity::BootIdentity::new(self.core.clone())
        {
            if keyset.keyset_sealed().await? {
                return Ok(true);
            }
        }
        let rows = self.core.identity().list_credentials_since(0).await?;
        Ok(rows
            .iter()
            .any(|row| super::at_rest::sealed_kid(&row.secret).is_some()))
    }

    /// The reload's pass (and every pass but the boot's): the store's plain refusal is adopted
    /// first (F3 SECAUDIT U1), as at boot, so keys a reload installs never re-seal a planted row.
    pub async fn rewrap_credentials_async(
        &self,
        now: u64,
    ) -> RecordStoreResult<super::at_rest::Rewrap> {
        if self.at_rest_keys().is_some() {
            self.plain_refusal_before_pass(now).await;
        }
        self.rewrap_pass_async(now).await
    }

    async fn rewrap_pass_async(&self, now: u64) -> RecordStoreResult<super::at_rest::Rewrap> {
        // A landed lost reply can already look freshly sealed. Resolve its original
        // receipt before stale filtering, and publish only the canonical snapshot.
        self.refresh_async().await?;
        if self.at_rest_keys().is_none() {
            return Ok(Default::default());
        }
        let mut pass = self
            .rewrap_rows_async(self.core.identity().list_credentials_since(0).await?, now)
            .await?;
        // The audit deployment keyset row is re-sealed in this same pass (SECRETS-AUDIT SA-1): a
        // row still sealed under the previous key (or plain) moves to the current key. A row this
        // pass could not re-write stays pending; a later boot or reload takes it up. A store that
        // cannot scope the boot records holds no keyset row.
        if let Ok(keyset) = crate::persistence::boot_identity::BootIdentity::new(self.core.clone())
        {
            match keyset
                .sealing_keyset_under(self.at_rest_keys())
                .rewrap_keyset()
                .await
            {
                Ok(true) => pass.resealed += 1,
                Ok(false) => {}
                Err(_) => pass.pending += 1,
            }
        }
        // Every owner of state sealed under the at-rest key answers in this pass before the pass
        // is complete and the previous key may be dropped (Designer 2A-sec-A 16:17 B1): the
        // identity credential rows above; the deployment keyset row above, which is the seal of the
        // audit chain's key certificate (its signing keys come from that keyset; the certificate
        // line itself is signed, not sealed); and the issuer's kept signing key, which its owner
        // re-seals through the seam. One that has not finished leaves the pass pending.
        if let Some(keys) = self.at_rest_keys() {
            match crate::issuer::seam::rewrap(self.core.clone(), keys).await {
                Ok(true) => pass.resealed += 1,
                Ok(false) => {}
                Err(_) => pass.pending += 1,
            }
        }
        Ok(pass)
    }
}

/// The store's plain refusal could not be read (F3 SECAUDIT U1): plain is refused for this
/// process (fail closed), and nothing is recorded.
#[cold]
fn plain_refusal_unreadable(error: &busbar_contract::records::RecordStoreError) {
    crate::diagnostics::diag_warn!(
        crate::diagnostics::CREDENTIAL_AT_REST_REWRAP_PENDING,
        error = %error,
        "the at-rest marker could not be read, so recoverable credentials stored in the clear \
         (v1:plain) are refused (BUSBAR-8039) and none is re-sealed; a boot that reads it re-seals \
         them if the store holds no sealed state"
    );
}

/// The plain refusal record was not written (F3 SECAUDIT U1): this process refuses plain anyway.
#[cold]
fn plain_refusal_unwritten(error: &str) {
    crate::diagnostics::diag_warn!(
        crate::diagnostics::CREDENTIAL_AT_REST_REWRAP_PENDING,
        error = %error,
        "the at-rest marker did not record that plain credentials are refused; this node refuses \
         them, and a later boot records it"
    );
}

/// One exact key row's revision and tombstone, applied to the cache. `true` when the row is live
/// and not older than what the cache holds, so the caller installs it. A tombstone revision
/// survives eviction, and an older same-key row cannot resurrect it.
pub(crate) fn admit_key_row(cache: &mut GovCaches, key: &VirtualKey) -> bool {
    if cache
        .key_revisions
        .get(&key.id)
        .is_some_and(|rev| *rev > key.revision)
    {
        return false;
    }
    cache.key_revisions.insert(key.id.clone(), key.revision);
    if key.deleted_at.is_some() {
        cache.by_id.remove(&key.id);
        crate::off_path::governance::runtime::identity_runtime_retain_credentials(
            &mut cache.by_credential,
            |(owner, _)| owner.id != key.id,
        );
        return false;
    }
    true
}

/// Install a live key row: every credential it owns and the id index hold this one shared row.
pub(crate) fn install_live_key(cache: &mut GovCaches, key: Arc<VirtualKey>) {
    for (owner, _) in cache.by_credential.values_mut() {
        if owner.id == key.id {
            *owner = key.clone();
        }
    }
    cache.by_id.insert(key.id.clone(), key);
}

pub(crate) fn committed_key(commit: &IdentityCommit, id: &str) -> RecordStoreResult<VirtualKey> {
    commit
        .keys
        .iter()
        .find(|key| key.id == id)
        .cloned()
        .ok_or_else(|| RecordStoreError("confirmed identity change omitted its key".into()))
}

/// The caches of `snapshot` as they stand at `now`: the caller's reading, taken after it read the
/// snapshot.
pub(crate) fn cache_snapshot(snapshot: IdentitySnapshot, now: u64) -> GovCaches {
    let (key_revisions, credential_revisions, by_id, by_credential) =
        crate::off_path::governance::runtime::identity_runtime_cache_maps(
            snapshot.keys,
            snapshot.credentials,
            now,
        );
    GovCaches {
        revision: snapshot.revision,
        key_revisions,
        credential_revisions,
        by_id,
        by_credential,
    }
}
