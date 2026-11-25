// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![expect(
    clippy::result_large_err,
    reason = "LimitBlocked is a public enum matched repo-wide; boxing it is a pt2 row"
)]
use super::*;
use busbar_contract::kept::Text;
use busbar_contract::redacted::Secret;
use busbar_kernel_ledger::cost::{
    fee_lane_of, plane_fee_lane, split_plane_lane, History, Money, MoneyError, MICROS_PER_CENT,
    PER_REQUEST,
};
use std::collections::BTreeMap;

use crate::store::now_ms as wall_ms;

#[path = "admitted_view.rs"]
pub(super) mod admitted_view;

use crate::diagnostics::{
    diag_debug, diag_error, diag_warn, ACCRUAL_GROUP_MISSING, BUDGET_FLUSH_PARTIAL_FAILURE,
};

#[path = "native_runtime.rs"]
pub(super) mod native_runtime;

#[path = "identity_runtime.rs"]
pub(super) mod identity_runtime;

#[path = "self_serve.rs"]
mod self_serve;
pub use self_serve::self_subject_id;

#[path = "ledger_adjust.rs"]
pub(crate) mod ledger_adjust;
pub use ledger_adjust::{
    metering_lane, AdjustRefused, Adjustment, PricedBucket, UsageAdjustment, ADJUST_DOWN_BUCKET,
    ADJUST_UP_BUCKET,
};

pub(crate) const REVOCATION_DURABLE_MARKER: &str = "REVOCATION APPLIED (cache reconcile degraded)";

pub(crate) const ROTATION_DURABLE_MARKER: &str = "ROTATION APPLIED (new secret not returned)";

/// One `PATCH /keys/{id}`: each field `None` leaves the stored value, `Some` replaces it. `allowed_scopes`
/// is the key's whole grant after the patch (`Some(None)` is never produced by the admin door: a
/// patch states grants, it never widens a key to every scope).
#[derive(Default)]
pub struct KeyEdit {
    pub enabled: Option<bool>,
    pub group: Option<Option<String>>,
    pub allowed_scopes: Option<Option<Vec<busbar_contract::records::ScopeRef>>>,
    pub labels: Option<std::collections::BTreeMap<String, String>>,
    pub expires_at: Option<Option<u64>>,
}

/// Typed commit boundary for credential mutations. Store failures carry no claim of rejection;
/// Applied identifies a completed durable write whose cache reconciliation failed.
#[derive(Debug)]
pub enum KeyMutationError {
    Store(RecordStoreError),
    Applied {
        key_id: String,
        operation: &'static str,
        reconcile: RecordStoreError,
    },
    /// Refused, nothing written: the request would re-enable a revoked key. Revoked is terminal.
    Revoked {
        key_id: String,
    },
}
impl From<RecordStoreError> for KeyMutationError {
    fn from(error: RecordStoreError) -> Self {
        Self::Store(error)
    }
}
impl std::fmt::Display for KeyMutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Applied {
                key_id, operation, ..
            } => write!(
                f,
                "{operation} applied to key '{key_id}'; cache reconciliation incomplete"
            ),
            // The coded form (`crate::diagnostics::coded`), written straight into the formatter.
            Self::Revoked { key_id } => {
                let banner = crate::diagnostics::REVOKED_KEY_REENABLE_REFUSED.banner();
                write!(
                    f,
                    "{banner}: key '{key_id}' is revoked, and a revoked key is never re-enabled; \
                     delete it instead, and a self-serve subject's next sign-in issues a new key. \
                     See {}{banner}",
                    crate::diagnostics::ERROR_DOCS_BASE
                )
            }
        }
    }
}
impl std::error::Error for KeyMutationError {}
impl From<KeyMutationError> for RecordStoreError {
    fn from(error: KeyMutationError) -> Self {
        match error {
            KeyMutationError::Store(error) => error,
            revoked @ KeyMutationError::Revoked { .. } => {
                rendered_error(<Self as From<String>>::from, revoked)
            }
            KeyMutationError::Applied {
                key_id,
                operation,
                reconcile,
            } => {
                let marker = if operation == "key.rotate" {
                    ROTATION_DURABLE_MARKER
                } else {
                    REVOCATION_DURABLE_MARKER
                };
                rendered_error(
                    <Self as From<String>>::from,
                    format_args!(
                        "{marker}: {operation} applied to key '{key_id}'; cache reconciliation incomplete ({reconcile})"
                    ),
                )
            }
        }
    }
}

/// A mint can commit its binding before cache reconciliation fails. An applied failure
/// exposes only the public key identifier; no issued credential is returned.
#[derive(Debug)]
pub enum MintError {
    Store(RecordStoreError),
    Applied {
        key_id: String,
        reconcile: RecordStoreError,
    },
}

impl std::fmt::Display for MintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Applied { key_id, .. } => write!(
                f,
                "MINT APPLIED (new secret not returned): key '{key_id}' was committed but cache reconciliation failed; revoke or delete this key before minting a replacement"
            ),
        }
    }
}

impl std::error::Error for MintError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Store(error) => error,
            Self::Applied { reconcile, .. } => reconcile,
        })
    }
}

impl From<RecordStoreError> for MintError {
    fn from(error: RecordStoreError) -> Self {
        Self::Store(error)
    }
}

impl From<MintError> for RecordStoreError {
    fn from(error: MintError) -> Self {
        match error {
            MintError::Store(error) => error,
            applied => rendered_error(<Self as From<String>>::from, applied),
        }
    }
}

impl GovState {
    pub fn core_store(&self) -> RecordStoreResult<&crate::persistence::facade::CoreStore> {
        Ok(self.core.as_ref())
    }

    pub fn core_store_handle(
        &self,
    ) -> RecordStoreResult<Arc<crate::persistence::facade::CoreStore>> {
        Ok(self.core.clone())
    }

    fn from_identity_cache(
        core: Arc<crate::persistence::facade::CoreStore>,
        keys: Option<SigningKeys>,
        caches: Arc<RwLock<GovCaches>>,
        refresh_order: Arc<CacheOrder>,
        denylist: Arc<revocation::RevocationSync>,
    ) -> RecordStoreResult<Self> {
        let mut boot_caller_ref = busbar_contract::secure::SecureArray::<32>::zeroed();
        busbar_contract::crypto::fill(&mut boot_caller_ref[..])
            .expect("OS randomness for the per-boot caller-reference key");
        let signer = keys.as_ref().map(|k| &k.signer);
        // Audit cursors are tagged under keys derived from the signing keys (M6-audit-late-fork).
        if keys.is_some() {
            install_cursor_keys(keys.as_ref());
        }
        let at_rest = keys.as_ref().map(|k| Arc::new(at_rest_keys_of(k)));
        let unit_checkpoints = unit_checkpoint::UnitCheckpointBook::default();
        let admissions = Arc::new(super::drain::AdmissionGate::over(
            unit_checkpoints.terminal_counter(),
        ));
        Ok(Self {
            observation_claims: claims::AsyncClaimSet::new(),
            observation_view: RwLock::default(),
            core,
            identity_claims: claims::AsyncClaimSet::new(),
            caches,
            concurrent: RwLock::default(),
            budget: Sharded::new(),
            fleet: Default::default(),
            selected_rates: Arc::new(super::selected_resource::SelectedRates::new()),
            unit_windows: super::unit_window::UnitWindows::new(),
            recovery_book: recovery::RecoveryBook::default(),
            correction_claims: claims::AsyncClaimSet::new(),
            corrections: std::sync::Mutex::default(),
            ticket_operations: tickets::TicketOperations::default(),
            budget_flushes: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            budget_flush_runner: BudgetFlushRunner::default(),
            fee_debt: super::fee_debt::FeeDebtProducer::default(),
            storeless: false,
            deleting_budget_buckets: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            pending_metering: PendingMetering::new(),
            unit_checkpoints,
            admissions,
            money_view: money_view::MoneyView::default(),
            caller_refs: Arc::new(RwLock::new(Some(Arc::new(match signer {
                Some(s) => crate::auth::CallerRefKey::derive(s.secret_bytes()),
                None => crate::auth::CallerRefKey::derive(&boot_caller_ref[..]),
            })))),
            deployment_caller_ref: RwLock::new(None),
            boot_caller_ref,
            signing: RwLock::new(keys.map(|k| Arc::new(SigningMaterial::new(k)))),
            at_rest: RwLock::new(at_rest),
            denylist,
            delegate_rate: Default::default(),
            refresh_order,
            #[cfg(test)]
            identity_wait_observer: std::sync::Mutex::new(None),
            transition_self_holds: RwLock::new(Default::default()),
            amendments: Arc::default(),
        })
    }

    #[must_use]
    pub fn amendments(&self) -> &Arc<crate::audit::amend::NodeAmendments> {
        &self.amendments
    }

    /// Installed only from the durable completed transition receipt before this state is served.
    pub fn install_transition_self_holds(&self, holds: std::collections::BTreeSet<String>) {
        *self
            .transition_self_holds
            .write()
            .unwrap_or_else(|p| p.into_inner()) = holds;
    }

    fn sync_revocations_if_stale(&self, now: u64) {
        self.denylist.refresh_if_stale(now);
    }

    pub fn signing_enabled(&self) -> bool {
        self.signing_material().is_some()
    }

    pub fn verify_token(
        &self,
        token: &str,
        now: u64,
        expected_aud: Option<&str>,
    ) -> Option<Arc<VirtualKey>> {
        self.verify_token_authority(token, now, expected_aud)
            .map(super::current_credential::VerifiedKeyAuthority::into_original_key)
    }

    /// WHY `verify_token` refused `token`, as the closed admin 401 reason (ADMIN-API r5 section
    /// 2.1): `credential_expired` (the token or its key row is past its expiry), `credential_revoked`
    /// (the subject is on the denylist, or the key is disabled) or `credential_invalid` (anything
    /// else, including a token no key holds). A failure-path read; the admission itself is
    /// `verify_token`.
    pub fn token_refusal(&self, token: &str, now: u64, expected_aud: Option<&str>) -> &'static str {
        let Some(material) = self.signing_material() else {
            return "credential_invalid";
        };
        match material.verifier.verify(token, now, expected_aud) {
            Err(super::signing::VerifyError::Expired) => "credential_expired",
            Err(_) => "credential_invalid",
            Ok(claims) => match self.lookup_by_sub(&claims.sub) {
                _ if self.is_revoked_at(&claims.sub, now) => "credential_revoked",
                Some(key) if key_row_expired(&key, now) => "credential_expired",
                Some(key) if !key.enabled => "credential_revoked",
                _ => "credential_invalid",
            },
        }
    }

    pub(super) fn standing_key(
        &self,
        claims: &super::signing::TokenClaims,
        now: u64,
    ) -> Option<Arc<VirtualKey>> {
        self.prepare_current_credentials(now);
        self.standing_key_cached(claims, now).ok()
    }

    /// Schedule the existing refresh outside the publication admission guard. A refresh failure
    /// retains the existing confirmed cache; this does not promise synchronous fleet freshness.
    pub fn prepare_current_credentials(&self, now: u64) {
        self.sync_revocations_if_stale(now);
    }

    /// The standing-key policy over already hydrated authority. No refresh is scheduled here.
    pub(super) fn standing_key_cached(
        &self,
        claims: &super::signing::TokenClaims,
        now: u64,
    ) -> Result<Arc<VirtualKey>, super::current_credential::CurrentCredentialRefusal> {
        use super::current_credential::CurrentCredentialRefusal;
        if self.denylist.contains(&claims.sub) {
            tracing::debug!(sub = %claims.sub, "signed-token rejected: subject is revoked");
            return Err(CurrentCredentialRefusal::Revoked);
        }

        match self.lookup_by_sub(&claims.sub) {
            Some(key)
                if key.binding_mode.as_deref() == Some(SELF_KEY_BINDING_MODE)
                    && key
                        .idp_subject
                        .as_deref()
                        .is_some_and(|subject| self.subject_held(subject)) =>
            {
                tracing::debug!(
                    sub = %claims.sub,
                    "signed-token rejected: the key's self-serve subject is held"
                );
                Err(CurrentCredentialRefusal::SubjectHeld)
            }
            Some(key) if key_row_expired(&key, now) => {
                tracing::debug!(
                    sub = %claims.sub,
                    "signed-token rejected: the key row's expires_at has passed"
                );
                Err(CurrentCredentialRefusal::KeyExpired)
            }
            Some(key)
                if key.enabled
                    && generation_matches(&key.generation_hash, claims.generation.as_deref()) =>
            {
                Ok(key)
            }
            Some(key) if key.enabled => {
                tracing::debug!(
                    sub = %claims.sub,
                    "signed-token rejected: the binding was rotated after this token was minted"
                );
                Err(CurrentCredentialRefusal::RotatedKey)
            }
            Some(_) => {
                tracing::debug!(sub = %claims.sub, "signed-token subject has no enabled binding");
                Err(CurrentCredentialRefusal::DisabledKey)
            }
            None => {
                tracing::debug!(sub = %claims.sub, "signed-token subject has no enabled binding");
                Err(CurrentCredentialRefusal::MissingKey)
            }
        }
    }

    pub fn lookup_by_sub(&self, sub: &str) -> Option<Arc<VirtualKey>> {
        self.caches_read().by_id.get(sub).cloned()
    }

    pub fn is_revoked(&self, sub: &str) -> bool {
        self.is_revoked_at(sub, busbar_kernel::store::now())
    }

    pub fn is_revoked_at(&self, sub: &str, now: u64) -> bool {
        self.sync_revocations_if_stale(now);
        self.denylist.contains(sub)
    }

    /// Have `cut` fired when `key` is revoked, when its row is published disabled, rotated,
    /// deleted or bound to another group, or when `until` (the admitted standing's expiry, Unix seconds) passes (at once, if
    /// any already has), for as long as the returned watch is held: how a live connection learns
    /// that a key one of its requests was admitted on no longer stands, here or on a peer (read
    /// by the revocation re-sync).
    pub fn watch_revocation(
        &self,
        key: &Arc<VirtualKey>,
        until: Option<u64>,
        delegate: Option<&super::delegate_token::DelegateClaims>,
        cut: &Arc<super::revocation::RevocationCut>,
    ) -> super::revocation::RevocationWatch {
        let watch = self.denylist.watch(&key.id, Some(key), until, cut);
        match delegate {
            Some(claims) => self.denylist.watch_delegate(watch, claims, cut),
            None => watch,
        }
    }

    #[must_use]
    pub fn caller_ref_slot(&self) -> crate::plane_driver::CallerRefs {
        Arc::clone(&self.caller_refs)
    }

    pub fn bind_deployment_caller_ref(&self, material: busbar_contract::secure::SecureArray<32>) {
        *self
            .deployment_caller_ref
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(material);
        self.refresh_caller_refs();
    }

    fn refresh_caller_refs(&self) {
        let key = match self.signing_material() {
            Some(m) => crate::auth::CallerRefKey::derive(m.signer.secret_bytes()),
            None => match self
                .deployment_caller_ref
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                Some(m) => crate::auth::CallerRefKey::derive(&m[..]),
                None => crate::auth::CallerRefKey::derive(&self.boot_caller_ref[..]),
            },
        };
        *self.caller_refs.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(key));
    }

    /// Signs `input` with the subkey of `domain`: appends the signature, then the signing key's
    /// id, to `out` (the caller's own buffer) and answers the signature's length. `None` = no
    /// key, and `out` is left as it was. The key id is written from the key itself, never copied
    /// into a value of its own.
    pub fn sign_in_domain(&self, domain: &str, input: &[u8], out: &mut Vec<u8>) -> Option<usize> {
        let m = self.signing_material()?;
        let signature = m.signer.sign_with_subkey(domain, input);
        out.extend_from_slice(&signature);
        out.extend_from_slice(m.signer.kid().as_bytes());
        Some(signature.len())
    }

    /// Signs `statement` with the engine identity key derived from the configured signing key
    /// (ENGINE-IDENTITY-PROOF): the key's raw public half and the signature, from one read of the
    /// signing material, so a concurrent rotation never pairs one key with another's signature.
    /// `None` = no `auth.signing_key`, and the engine states no identity it can prove.
    pub fn sign_engine_identity(&self, statement: &[u8]) -> Option<([u8; 32], [u8; 64])> {
        let m = self.signing_material()?;
        Some(m.signer.sign_engine_identity(statement))
    }

    pub fn record_counts_served_in_era(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        lane: &str,
        provider: Option<&str>,
        units: &std::collections::BTreeMap<String, Count>,
        now: u64,
        era: RawRateEra,
    ) -> Result<(), CountError> {
        self.record_counts_served_on(cost, key, None, member_set, lane, provider, units, now, era)
    }

    /// [`Self::record_counts_served_in_era`] over the budget chain the unit's admission resolved
    /// and carried ([`crate::governance::FeeCharge::chain`]), where it carried one.
    pub fn record_counts_served_on(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        chain: Option<&crate::cost::ChainPlan>,
        member_set: &str,
        lane: &str,
        provider: Option<&str>,
        units: &std::collections::BTreeMap<String, Count>,
        now: u64,
        era: RawRateEra,
    ) -> Result<(), CountError> {
        self.record_counts_then(
            cost,
            key,
            chain,
            member_set,
            lane,
            provider,
            units,
            now,
            era,
            || {},
        )
        .map(|_| ())
    }

    /// SETTLE (design d): the admitted unit of work's actual counts are posted to its budget
    /// cells exactly as [`Self::record_counts_served_on`] posts them (over the chain its
    /// admission carried, in its admission's rate era), and its grant's hold on capped windows is
    /// given back AFTER the counts are added, under the same shard guards, so no admission ever
    /// reads the window with the hold gone and the counts not yet there. (A key whose group is
    /// gone posts to its own bucket only; the hold is then given back after that post, which
    /// still never lets the window read short.) A report with
    /// nothing to post gives the hold back at once: the unit used nothing. A refused report
    /// posts nothing and keeps the hold, which the grant's drop then releases. Called once per
    /// unit of work, for its final counts: the hold is the whole admission's, so a unit sharing
    /// its grant with others settles it only when the last of them has its counts posted.
    pub fn record_counts_settled(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        grant: &AdmitGrant,
        member_set: &str,
        lane: &str,
        provider: Option<&str>,
        units: &std::collections::BTreeMap<String, Count>,
        now: u64,
    ) -> Result<(), CountError> {
        let charge = grant.charge();
        let release = || {
            let hold = grant.unit_hold().take();
            if let Some(hold) = hold {
                hold.release();
            }
        };
        let posted = self.record_counts_then(
            cost,
            key,
            charge.chain(),
            member_set,
            lane,
            provider,
            units,
            now,
            charge.raw_era(),
            release,
        )?;
        if !posted {
            // Nothing was posted, so no settled count moves: the hold is given back as is.
            let hold = grant.unit_hold().take();
            drop(hold);
        }
        Ok(())
    }

    /// The posting of [`Self::record_counts_served_on`]; `after_publish` runs once the counts are
    /// published, under the guards that published them. `Ok(false)`: nothing to post (every count
    /// zero), so nothing was published and `after_publish` did not run.
    fn record_counts_then(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        chain: Option<&crate::cost::ChainPlan>,
        member_set: &str,
        lane: &str,
        provider: Option<&str>,
        units: &std::collections::BTreeMap<String, Count>,
        now: u64,
        era: RawRateEra,
        after_publish: impl FnOnce(),
    ) -> Result<bool, CountError> {
        if units.values().all(|v| v.is_zero()) {
            return Ok(false);
        }

        if units.values().any(|n| n.is_negative()) {
            return Err(CountError::Negative);
        }
        // M10 dark seam: the counts and their metering are ONE tail (the open unit end's, else
        // one of their own; off until SW).
        let _tail = super::batch::seam::grouped();

        let (set_plane, set) = split_plane_lane(member_set);
        // Chains are a handful of buckets deep: the borrowed targets live on the stack.
        let mut targets: ChainScratch<ChainTarget<'_>> = ChainScratch::new();
        match cost.chain_carried(key, chain) {
            Ok(chain) => targets.extend(chain.iter().filter(|b| b.applies_to(set_plane, set)).map(
                |b| ChainTarget {
                    bucket: b.bucket_id,
                    window: budget_window(b.window, now),
                    group: b.group_name,
                },
            )),
            Err(missing) => {
                diag_debug!(ACCRUAL_GROUP_MISSING, key = %key.id, group = missing,
                    "group missing at accrual; tokens ledgered to the key bucket only");
                targets.push(ChainTarget {
                    bucket: &key.id,
                    window: 0,
                    group: None,
                });
            }
        }
        self.accrue_count_targets_then(
            &targets[..],
            lane,
            BudgetEra::at(era, now),
            units,
            now,
            || self.meter_classes(key, lane, provider, units, era, now),
            after_publish,
        )
        .map(|()| true)
    }

    fn meter_classes(
        &self,
        key: &VirtualKey,
        lane: &str,
        provider: Option<&str>,
        units: &std::collections::BTreeMap<String, Count>,
        era: RawRateEra,
        now: u64,
    ) -> Result<(), CountError> {
        let (plane, subject) = busbar_kernel_ledger::cost::split_plane_lane(lane);
        // Every class this call ledgered is metered here, on every plane, and nowhere else: the
        // metered request adds only its request count. Lent from the caller's counts: the pending
        // cell adds them in place and copies a class name only the first time it counts that class.
        let usage_units = units
            .iter()
            .filter(|(_, n)| !n.is_zero())
            .map(|(class, n)| (class, *n));
        if usage_units.clone().next().is_none() {
            return Ok(());
        }
        let (metered_lane, provider) = metering_columns(lane, plane, subject, provider);
        let key = MeterKeyRef {
            key_id: &key.id,
            bucket: metering_bucket(now),
            lane: metered_lane,
            provider,
            priced_from_ms: era.effective_from,
            key_group_at_use: key.group.as_deref().unwrap_or(""),
            version: era.entry_id,
        };
        self.pending_metering.try_accrue_units_ref(key, usage_units)
    }

    /// M10 B2b, A HELD SESSION'S NEGATIVE REMAINDER (designer M10-SESSION-END-BELOW-PUBLISHED
    /// option 1; the doctor's ruling allows a signed accrual here and NEVER for an ordinary unit):
    /// `returned` (every class negative) is what the session's end bills BELOW what its running
    /// reports already published, taken back from exactly where they published it: the same chain,
    /// member set and lane as [`Self::record_counts_served_on`], the admission's cohort, the arrival
    /// window (`now` is the session's arrival, so a window that rolled since keeps the return under
    /// its own window), and the same metering row. It only returns what the same session published
    /// there, so the committed sum cannot go below zero. In memory a cell NEVER goes below zero: a
    /// return the cell no longer holds (a correction took it, the cell was released) is clamped,
    /// counted ([`super::batch::build::session_clamped_total`]) and logged, and the tail carries
    /// only what was returned. A rolled window's return is parked under that window, bounded by
    /// the session's own published count there (as a parked refund is).
    pub(crate) fn record_session_returned(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        chain: Option<&crate::cost::ChainPlan>,
        member_set: &str,
        lane: &str,
        provider: Option<&str>,
        returned: &BTreeMap<String, Count>,
        now: u64,
        era: RawRateEra,
    ) -> Result<(), CountError> {
        if returned.values().any(|n| !n.is_negative()) {
            return Err(CountError::Malformed);
        }
        if returned.is_empty() {
            return Ok(());
        }
        // M10 dark seam: the cells and the metering row given back are ONE tail (the open unit
        // end's; off until SW).
        let _tail = super::batch::seam::grouped();
        let (set_plane, set) = split_plane_lane(member_set);
        let mut targets: ChainScratch<ChainTarget<'_>> = ChainScratch::new();
        match cost.chain_carried(key, chain) {
            Ok(chain) => targets.extend(chain.iter().filter(|b| b.applies_to(set_plane, set)).map(
                |b| ChainTarget {
                    bucket: b.bucket_id,
                    window: budget_window(b.window, now),
                    group: b.group_name,
                },
            )),
            Err(missing) => {
                diag_debug!(ACCRUAL_GROUP_MISSING, key = %key.id, group = missing,
                    "group missing at a session's return; returned to the key bucket only");
                targets.push(ChainTarget {
                    bucket: &key.id,
                    window: 0,
                    group: None,
                });
            }
        }
        let cohort = BudgetEra::at(era, now);
        for target in &targets {
            self.return_session_bucket(target.bucket, target.window, lane, cohort, returned)?;
        }
        self.meter_session_returned(key, lane, provider, returned, era, now)
    }

    /// One bucket of [`Self::record_session_returned`], under its shard lock.
    fn return_session_bucket(
        &self,
        bucket_id: &str,
        window: u64,
        lane: &str,
        cohort: BudgetEra,
        returned: &BTreeMap<String, Count>,
    ) -> Result<(), CountError> {
        let mut map = self.budget.write(bucket_id);
        // Micro-units actually given back per class (negative), for the tail.
        let mut applied: BTreeMap<&str, i128> = BTreeMap::new();
        let mut clamped = 0usize;
        match map.get_mut(bucket_id) {
            Some(cell) if cell.window_start == window => {
                let row = cell
                    .lanes
                    .iter()
                    .find(|m| &*m.lane == lane && m.cohort() == cohort);
                for (class, n) in returned {
                    let want = n.micros().checked_neg().ok_or(CountError::Overflow)?;
                    let held = row
                        .and_then(|m| m.cur.get(class))
                        .map_or(0, |held| held.micros().max(0));
                    let take = want.min(held);
                    if take < want {
                        clamped += 1;
                    }
                    if take > 0 {
                        applied.insert(class.as_str(), -take);
                    }
                }
                if !applied.is_empty() {
                    cell.mutate(|cell| {
                        let Some(row) = (cell.lanes.iter_mut())
                            .find(|m| &*m.lane == lane && m.cohort() == cohort)
                        else {
                            return;
                        };
                        for (class, change) in &applied {
                            if let Some(slot) = row.cur.get_mut(*class) {
                                // Never below zero, on the branch's copy too.
                                let take =
                                    change.checked_neg().unwrap_or(0).min(slot.micros().max(0));
                                if let Ok(left) = slot.checked_sub(Count::from_micros(take)) {
                                    *slot = left;
                                }
                            }
                        }
                        cell.dirty = true;
                    });
                }
            }
            Some(cell) if cell.window_start > window => {
                // The window rolled since the session published: what it published there was
                // moved under that window (or already written), so the return parks under it.
                let mut plain = super::exact_debt::ExactUsageDelta::default();
                let mut dated = (cohort != BudgetEra::from(0))
                    .then(super::exact_debt::ExactUsageDelta::default);
                let dated_lane = dated.is_some().then(|| cohort_lane(cohort, lane));
                for (class, n) in returned {
                    plain.checked_unit(lane, class, n.micros())?;
                    if let (Some(dated), Some(name)) = (dated.as_mut(), dated_lane.as_deref()) {
                        dated.checked_unit(name, class, n.micros())?;
                    }
                    applied.insert(class.as_str(), n.micros());
                }
                cell.park(window, plain);
                if let Some(dated) = dated {
                    cell.park_eras(window, dated);
                }
                cell.mutate(|cell| cell.dirty = true);
            }
            // Released, or still on an older window than the arrival: nothing the session
            // published is held here.
            _ => clamped = returned.len(),
        }
        drop(map);
        if clamped > 0 {
            for _ in 0..clamped {
                super::batch::build::count_session_clamped();
            }
            tracing::warn!(
                bucket = bucket_id,
                window,
                classes = clamped,
                reason = super::batch::build::SESSION_CLAMP_REASON,
                "a held session's negative remainder was clamped at zero: the cell no longer held what it published"
            );
        }
        if super::batch::seam::building() && !applied.is_empty() {
            super::batch::seam::add(|tail| {
                super::batch::build::session_returned(
                    tail, bucket_id, window, lane, cohort, &applied,
                )
            });
        }
        Ok(())
    }

    /// The metering row of [`Self::record_session_returned`]: the identity
    /// [`Self::meter_classes`] files the session's classes under, given the negative classes
    /// (`MeterCounts::try_merge_session_units`). The pending row nets only what it still holds
    /// (today's flusher refuses a negative class); a row that nets to nothing is dropped.
    fn meter_session_returned(
        &self,
        key: &VirtualKey,
        lane: &str,
        provider: Option<&str>,
        returned: &BTreeMap<String, Count>,
        era: RawRateEra,
        now: u64,
    ) -> Result<(), CountError> {
        let (plane, subject) = busbar_kernel_ledger::cost::split_plane_lane(lane);
        let (metered_lane, provider) = metering_columns(lane, plane, subject, provider);
        let identity = super::batch::build::meter_identity(MeterKeyRef {
            key_id: &key.id,
            bucket: metering_bucket(now),
            lane: metered_lane,
            provider,
            priced_from_ms: era.effective_from,
            key_group_at_use: key.group.as_deref().unwrap_or(""),
            version: era.entry_id,
        });
        let mut map = self
            .pending_metering
            .shard_for(&key.id)
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // Today's flusher refuses a negative class (`metering_flush::metering_chunk`), so the
        // pending row only nets what it still holds: never below zero. What it cannot net (the
        // running rows were already written) is counted with the clamps; the tail below still
        // returns all of it (the cold path's committed rows hold what it returns).
        let mut netted: BTreeMap<String, Count> = BTreeMap::new();
        let mut clamped = 0usize;
        let row = map.get_mut(&identity);
        for (class, n) in returned {
            let want = Count::ZERO.checked_sub(*n)?;
            let held = row
                .as_ref()
                .and_then(|row| row.usage_units.get(class))
                .map_or(Count::ZERO, |held| (*held).max(Count::ZERO));
            let take = want.min(held);
            if take < want {
                clamped += 1;
            }
            if !take.is_zero() {
                netted.insert(class.clone(), Count::ZERO.checked_sub(take)?);
            }
        }
        if let Some(row) = row {
            if !netted.is_empty() {
                row.try_merge_session_units(&netted)?;
                if row.is_zero() {
                    map.remove(&identity);
                }
            }
        }
        drop(map);
        if clamped > 0 {
            for _ in 0..clamped {
                super::batch::build::count_session_clamped();
            }
            tracing::warn!(
                key = %key.id,
                classes = clamped,
                reason = super::batch::build::SESSION_CLAMP_REASON,
                "a held session's negative remainder found its metering row already written: the pending row stays at zero"
            );
        }
        if super::batch::seam::building() {
            let delta = super::batch::MeterDelta {
                pricing: None,
                requests: 0,
                usage_units: returned.clone(),
            };
            super::batch::seam::add(|tail| tail.add_session_meter(identity, delta));
        }
        Ok(())
    }

    pub fn record_lane_counts_in_era(
        &self,
        key: &VirtualKey,
        lane: &str,
        provider: Option<&str>,
        units: &std::collections::BTreeMap<String, Count>,
        now: u64,
        era: RawRateEra,
    ) -> Result<(), CountError> {
        if units.values().any(|n| n.is_negative()) {
            return Err(CountError::Negative);
        }
        self.record_lane_metering_attributed(
            &key.id,
            key.group.as_deref().unwrap_or(""),
            lane,
            provider,
            now,
            era,
        )?;
        Ok(())
    }

    /// One metered request on `lane`: its request count only. The request's class counts are
    /// metered by the unit accrual that ledgered them (`Self::meter_classes`), on every plane.
    pub(crate) fn record_lane_metering_attributed(
        &self,
        key_id: &str,
        key_group_at_use: &str,
        lane: &str,
        provider: Option<&str>,
        now: u64,
        era: RawRateEra,
    ) -> Result<(), CountError> {
        match split_plane_lane(lane) {
            ("", _) => {
                if let Some(provider) = provider {
                    let add = MeterCounts::request();
                    self.try_record_metered_request_in_era(
                        key_id,
                        key_group_at_use,
                        lane,
                        provider,
                        add,
                        now,
                        era,
                    )?;
                }
            }
            (plane, subject) => {
                let add = MeterCounts::request();
                let (metered_lane, provider) = metering_columns(lane, plane, subject, provider);
                self.try_record_metered_request_in_era(
                    key_id,
                    key_group_at_use,
                    metered_lane,
                    provider,
                    add,
                    now,
                    era,
                )?;
            }
        }
        Ok(())
    }

    /// Test and embedder-test entry only: it reads the legacy usage shape no production path builds.
    #[cfg(any(test, feature = "test-support"))]
    pub fn record_metering(
        &self,
        key_id: &str,
        lane: &str,
        provider: &str,
        usage: Option<&busbar_contract::billing::TokenUsage>,
        now: u64,
    ) {
        if usage.is_some_and(|u| !u.refused_counts.is_empty()) {
            tracing::warn!(
                key = key_id,
                "metering refused: provider reported invalid exact counts"
            );
            return;
        }
        // The request and every class count it reports, each under its class: the exact map when the
        // reader supplied one, else the legacy integer fields under the classes they project.
        let mut add = MeterCounts::request();
        let counted = if let Some(exact) = usage.and_then(|u| u.exact_counts.as_ref()) {
            if exact.values().any(|n| n.is_negative()) {
                tracing::warn!(key = key_id, "metering refused: negative exact count");
                return;
            }
            add.try_merge_units(exact.iter().map(|(class, n)| (class, *n)))
        } else if let Some(usage) = usage {
            let legacy = crate::off_path::governance::runtime::legacy_usage_counts(usage);
            add.try_merge_units(legacy.iter().map(|(class, n)| (class, *n)))
        } else {
            Ok(())
        };
        if counted.is_err() {
            tracing::warn!(key = key_id, "metering refused: counts out of range");
            return;
        }
        self.record_metered_request(key_id, "", lane, provider, add, now);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn record_metered_request(
        &self,
        key_id: &str,
        key_group_at_use: &str,
        lane: &str,
        provider: &str,
        add: MeterCounts,
        now: u64,
    ) {
        self.record_metered_request_dated(
            key_id,
            key_group_at_use,
            lane,
            provider,
            add,
            now,
            &crate::store::now_ms,
            &crate::rate_apply::era_at,
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record_metered_request_dated<E: Into<RawRateEra>>(
        &self,
        key_id: &str,
        key_group_at_use: &str,
        lane: &str,
        provider: &str,
        add: MeterCounts,
        now: u64,
        clock_ms: &dyn Fn() -> u64,
        dater: &dyn Fn(u64) -> E,
    ) {
        let era = dater(clock_ms()).into();
        self.record_metered_request_in_era(key_id, key_group_at_use, lane, provider, add, now, era);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record_metered_request_in_era(
        &self,
        key_id: &str,
        key_group_at_use: &str,
        lane: &str,
        provider: &str,
        add: MeterCounts,
        now: u64,
        era: RawRateEra,
    ) {
        self.try_record_metered_request_in_era(
            key_id,
            key_group_at_use,
            lane,
            provider,
            add,
            now,
            era,
        )
        .expect("metering accumulation exceeds Count range");
    }

    fn try_record_metered_request_in_era(
        &self,
        key_id: &str,
        key_group_at_use: &str,
        lane: &str,
        provider: &str,
        add: MeterCounts,
        now: u64,
        era: RawRateEra,
    ) -> Result<(), CountError> {
        let key = MeterKeyRef {
            key_id,
            bucket: metering_bucket(now),
            lane,
            provider,
            priced_from_ms: era.effective_from,
            key_group_at_use,
            version: era.entry_id,
        };
        self.pending_metering.try_accrue_ref(key, add)
    }

    #[cfg(test)]
    pub fn pending_metering_totals(&self) -> (usize, MeterCounts) {
        self.pending_metering.totals()
    }

    pub async fn flush_metering(&self) -> usize {
        self.flush_metering_deduped(false).await
    }

    pub async fn flush_metering_final(&self) -> usize {
        self.flush_metering_deduped(true).await
    }

    pub fn rate_headroom(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: Option<&str>,
        now: u64,
    ) -> Option<f64> {
        let chain = cost.chain_for(key).ok()?;
        self.rate_headroom_on(
            chain.iter().copied().filter(|bucket| match member_set {
                Some(member_set) => {
                    // The qualified set `<instance>\u{1f}<set>`: its scope is judged under that plane.
                    let (plane, set) = split_plane_lane(member_set);
                    bucket.applies_to(plane, set)
                }
                None => bucket.scope.is_none(),
            }),
            now,
        )
    }

    fn rate_headroom_on<'a>(
        &self,
        buckets: impl Iterator<Item = crate::cost::ChainBucket<'a>>,
        now: u64,
    ) -> Option<f64> {
        let mut headroom: Option<f64> = None;
        for bucket in buckets {
            if bucket.requests_cap.is_none() && bucket.unit_caps.is_empty() {
                continue;
            }

            let window = budget_window(bucket.window, now);

            let frac = |used: u64, cap: u64| -> f64 {
                if cap == 0 {
                    0.0
                } else {
                    1.0 - (used as f64 / cap as f64)
                }
            };
            let mut h = f64::INFINITY;
            {
                // One read of the cell answers every cap of the bucket, as one snapshot.
                let cells = self.budget.read(bucket.bucket_id);
                let cell = cells
                    .get(bucket.bucket_id)
                    .filter(|cell| cell.window_start == window);
                if let Some(cap) = bucket.requests_cap {
                    h = h.min(frac(cell.map_or(0, |cell| cell.requests), cap));
                }
                for &(name, cap) in bucket.unit_caps {
                    let used = cell.map_or(Count::ZERO, |cell| cell.unit_total(name));
                    h = h.min(if cap == 0 {
                        0.0
                    } else {
                        1.0 - used.micros() as f64 / whole_count(cap).micros() as f64
                    });
                }
            }
            let h = h.clamp(0.0, 1.0);
            headroom = Some(headroom.map_or(h, |cur: f64| cur.min(h)));
        }
        headroom
    }

    pub(crate) fn caches_read(&self) -> std::sync::RwLockReadGuard<'_, GovCaches> {
        self.caches.read().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn caches_write(&self) -> std::sync::RwLockWriteGuard<'_, GovCaches> {
        self.caches.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Installs `signer` with no signing-key rotation in progress (no verify-only delegate keys).
    pub fn set_signing_key(&self, signer: Option<crate::governance::signing::TokenSigner>) {
        self.set_signing_keys(signer.map(SigningKeys::from));
    }

    /// Installs the resolved `auth.signing_key` and its `auth.signing_keys_verify_only` secrets, at
    /// boot and on every reload: the delegate keyset is rebuilt from both, so a delegate signed under a
    /// verify-only key verifies exactly while that key is listed.
    pub fn set_signing_keys(&self, keys: Option<SigningKeys>) {
        // The audit cursor keys and the at-rest keys move with the config's signing keys, together:
        // `None` drops both, and a previous key the config no longer names leaves both (Designer 2A
        // 14:22 B2, 15:08 point 4).
        install_cursor_keys(keys.as_ref());
        let at_rest = keys.as_ref().map(|k| Arc::new(at_rest_keys_of(k)));
        let next = keys.map(|k| Arc::new(SigningMaterial::new(k)));
        *self.signing.write().unwrap_or_else(|e| e.into_inner()) = next;
        *self.at_rest.write().unwrap_or_else(|e| e.into_inner()) = at_rest;
        self.refresh_caller_refs();
    }

    pub fn set_at_rest_keys(&self, keys: Option<super::at_rest::AtRestKeys>) -> bool {
        fn kids(k: Option<&super::at_rest::AtRestKeys>) -> Option<(&str, Option<&str>)> {
            k.map(|k| (k.kid(), k.previous_kid()))
        }
        let next = keys.map(Arc::new);
        let mut slot = self.at_rest.write().unwrap_or_else(|e| e.into_inner());
        let changed = kids(slot.as_deref()) != kids(next.as_deref());
        *slot = next;
        changed
    }

    pub fn at_rest_enabled(&self) -> bool {
        self.at_rest_keys().is_some()
    }

    /// Core's at-rest keys, when a signing key is configured: the issuer of core credentials seals
    /// what it generates under them.
    pub(crate) fn at_rest_keys(&self) -> Option<Arc<super::at_rest::AtRestKeys>> {
        self.at_rest
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The login attempt limiter's account key, derived from the configured signing key; `None`
    /// without one (no boot-random fallback: per-node keys would split the shared budget).
    pub(crate) fn login_account_keyer(
        &self,
    ) -> Option<crate::auth::login_limits::key::AccountKeyer> {
        self.signing_material()
            .map(|m| crate::auth::login_limits::key::AccountKeyer::derive(m.signer.secret_bytes()))
    }

    /// The login-state cookie's MAC key, derived from the configured signing key.
    pub(crate) fn login_state_key(&self) -> Option<crate::auth::login_limits::key::StateKey> {
        self.signing_material()
            .map(|m| crate::auth::login_limits::key::StateKey::derive(m.signer.secret_bytes()))
    }

    /// The key pair a redirect login's plugin STATE is sealed under, derived from the configured
    /// signing key.
    pub(crate) fn login_seal_key(&self) -> Option<crate::auth::login_seal::LoginSeal> {
        self.signing_material()
            .and_then(|m| crate::auth::login_seal::LoginSeal::derive(m.signer.secret_bytes()))
    }

    pub(crate) fn signing_material(&self) -> Option<Arc<SigningMaterial>> {
        self.signing
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub async fn delete_key(&self, id: &str) -> RecordStoreResult<()> {
        self.delete_key_outcome_async(id).await.map_err(Into::into)
    }

    pub fn reclaim_group_cells(&self, group: &str) -> usize {
        // Runs only when an operator deletes a group (control plane).
        let dropped = crate::off_path::governance::state::state_reclaim_group_cells(
            self.budget.write_all(),
            group,
        );

        self.concurrent
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(group);
        dropped
    }

    pub async fn hydrate_budgets_async(
        &self,
        cost: &crate::cost::CostBasis,
        now: u64,
    ) -> RecordStoreResult<()> {
        let keys = self.core_store()?.identity().list_keys().await?;
        let buckets = crate::off_path::governance::state::state_hydration_buckets(&keys, cost);
        for (bucket_id, period, group) in buckets {
            let window = budget_window(period, now);
            let mut cell = self.stored_cell_async(&bucket_id, window).await?;
            self.observation_total_async(&bucket_id, window).await?;
            if cell.requests == 0 && cell.lanes.is_empty() {
                continue;
            }

            cell.last_touch = now;
            let mut cells = self.budget.write(&bucket_id);
            if let Some(group) = group {
                cell.group_owners.insert(group);
            }
            if let Some(previous) = cells.get(bucket_id.as_str()) {
                if previous.correction.is_some() || previous.dirty || previous.flushing != 0 {
                    return Err(RecordStoreError(
                        "budget hydration has unresolved raw usage custody".into(),
                    ));
                }
                cell.group_owners
                    .extend(previous.group_owners.iter().cloned());
            }
            crate::governance::sharded::put(&mut cells, &bucket_id, cell);
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn money_view_pricings(&self) -> u64 {
        self.money_view.pricings()
    }

    pub(crate) fn price_cell(
        &self,
        cost: &crate::cost::CostBasis,
        include_request_fee: bool,
        cell: &BudgetCell,
    ) -> RecordStoreResult<Result<DerivedUsage, MoneyError>> {
        #[cfg(test)]
        self.money_view.priced();

        let spend = cell.spend(cost, include_request_fee);
        let units = native_runtime::sum_counts(
            cell,
            &crate::persistence::observations::BudgetTotal::default(),
        )?;
        Ok(spend
            .and_then(Money::minor_i64)
            .map(|spend_cents| DerivedUsage {
                spend_cents,
                requests: cell.requests,
                units,
            }))
    }

    /// Consult durable observation liability before ordinary admission. No process-local
    /// zero default is used after restart; a failed authoritative read refuses spend.
    pub async fn check_observation_admission(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
    ) -> Result<(), LimitBlocked> {
        self.check_observation_admission_on(cost, key, None, member_set, now)
            .await
    }

    /// [`Self::check_observation_admission`] over the budget chain the unit resolved once for
    /// its admission ([`crate::cost::CostBasis::plan_chain`]), where it resolved one.
    async fn check_observation_admission_on(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        chain: Option<&crate::cost::ChainPlan>,
        member_set: &str,
        now: u64,
    ) -> Result<(), LimitBlocked> {
        use crate::persistence::observations::ObservationStore;
        use busbar_kernel_ledger::cost::NANOS_PER_CENT;
        if !ObservationStore::supports(&self.core) {
            return Ok(());
        }
        let store = ObservationStore::open(self.core.clone()).expect("durability support checked");
        let (plane, set) = split_plane_lane(member_set);
        let chain = cost
            .chain_carried(key, chain)
            .map_err(crate::cold::governance::state::state_missing_group)?;
        let blocked = |bucket: &crate::cost::ChainBucket<'_>, metric| {
            bucket_refusal(bucket, metric, None, None, None)
        };
        match store.has_accounting().await {
            Ok(false) => return Ok(()),
            Ok(true) => {}
            Err(_) => {
                return Err(chain.iter().find(|b| b.applies_to(plane, set)).map_or_else(
                    || LimitBlocked::MissingGroup(Text::fixed("accounting unavailable")),
                    |b| blocked(b, "budget"),
                ))
            }
        }
        let ordinary = self.ordinary_budget_state_on(cost, &chain, now);
        for bucket in chain.iter().filter(|b| b.applies_to(plane, set)) {
            let window = budget_window(bucket.window, now);
            let id = crate::plane_driver::observation_budget_id(bucket.bucket_id, window);
            let _claim = self.observation_claims.claim_async(id.clone()).await;
            let total = store
                .budget(&id)
                .await
                .map_err(|_| blocked(bucket, "budget"))?;
            self.cache_observation_total(bucket.bucket_id, window, total.clone());
            let liability = total
                .liability_nanos()
                .map_err(|_| blocked(bucket, "budget"))?;
            let ordinary_cell = self
                .budget
                .read(bucket.bucket_id)
                .get(bucket.bucket_id)
                .filter(|cell| cell.window_start == window)
                .cloned()
                .unwrap_or_default();
            // Each named cap, in the bucket's order, then each budget of a unit: the delayed count
            // of its unit on every lane (each lane counting only the classes that count toward it
            // there) on top of the ordinary cell's count of it. A budget of a unit refuses as a
            // budget, naming its unit.
            let counted = (bucket.unit_caps.iter())
                .map(|&(name, cap)| (name, cap, None))
                .chain(
                    (bucket.unit_budgets.iter())
                        .map(|budget| (budget.unit, budget.cap, Some(budget.unit))),
                );
            for (name, cap, of) in counted {
                let refuse = |bucket: &crate::cost::ChainBucket<'_>| match of {
                    None => blocked(bucket, name),
                    Some(unit) => bucket_refusal(bucket, "budget", Some(unit), None, None),
                };
                let mut observed = Count::ZERO;
                for (lane, counts) in &total.units {
                    observed = units::total_of(
                        name,
                        lane,
                        counts.iter().map(|(class, count)| (class.as_str(), *count)),
                    )
                    .and_then(move |on_lane| observed.checked_add(on_lane))
                    .map_err(|_| refuse(bucket))?;
                }
                if !observed.is_zero()
                    && ordinary_cell
                        .unit_total(name)
                        .checked_add(observed)
                        .map_or(true, |n| n >= whole_count(cap))
                {
                    return Err(refuse(bucket));
                }
            }
            // Let the ordinary governor retain its existing free, estimate and downgrade
            // semantics when this cell has no delayed accounting liability.
            if liability == 0 {
                continue;
            }
            let Some(cap) = bucket.budget_cap else {
                continue;
            };
            let ordinary_nanos = ordinary
                .iter()
                .find(|b| b.bucket_id == bucket.bucket_id)
                .and_then(|b| u128::try_from(b.spend_micros_at_current_rate).ok())
                .and_then(|v| v.checked_mul(1_000));
            let used = ordinary_nanos.and_then(|ordinary| liability.checked_add(ordinary));
            let added = u128::try_from(cost.request_fee_on(plane))
                .ok()
                .and_then(|v| v.checked_mul(NANOS_PER_CENT));
            let cap_nanos = u128::try_from(cap)
                .ok()
                .and_then(|v| v.checked_mul(NANOS_PER_CENT));
            if !used
                .zip(added)
                .zip(cap_nanos)
                .is_some_and(|((used, added), cap)| {
                    used < cap && used.checked_add(added).is_some_and(|v| v <= cap)
                })
            {
                return Err(blocked(bucket, "budget"));
            }
        }
        Ok(())
    }

    pub(crate) fn cache_observation_total(
        &self,
        bucket: &str,
        window: u64,
        total: crate::persistence::observations::BudgetTotal,
    ) {
        let mut view = self
            .observation_view
            .write()
            .unwrap_or_else(|e| e.into_inner());
        // Synchronous views consult only spent and reserved money. A missing cell
        // represents both as zero, including when a close releases the last reserve.
        if total.spent_nanos == 0 && total.reserved_nanos == 0 {
            if let Some(windows) = view.get_mut(bucket) {
                windows.remove(&window);
                if windows.is_empty() {
                    view.remove(bucket);
                }
            }
            return;
        }
        match view.get_mut(bucket) {
            Some(windows) => {
                windows.insert(window, total);
            }
            None => crate::cold::governance::state::state_observation_first(
                &mut view, bucket, window, total,
            ),
        }
    }

    /// Synchronous hook/stream view uses the last authoritative read. Admission itself
    /// always refreshes above; this cache never proves that an unhydrated liability is zero.
    pub fn budget_state(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        now: u64,
    ) -> Vec<busbar_contract::hooks::BudgetBucketState> {
        let mut states = self.ordinary_budget_state(cost, key, now);
        self.apply_observation_liability(&mut states);
        states
    }

    /// The least budget remaining over the key's budget limits that apply to `member_set` (a
    /// unit's member set of plane instance `plane`), split by what each limit running dry does to
    /// a live session or stream unit. Read like [`Self::budget_state`]: the last authoritative
    /// read plus the observation liability.
    pub(crate) fn session_budget_remaining(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        now: u64,
        plane: &str,
        member_set: &str,
    ) -> admitted_view::SessionRemaining {
        let Ok(chain) = cost.chain_for(key) else {
            return admitted_view::SessionRemaining::default();
        };
        let buckets = || {
            chain
                .iter()
                .copied()
                .filter(|bucket| bucket.applies_to(plane, member_set))
        };
        let mut states = self.ordinary_budget_state_buckets(cost, buckets(), now);
        self.apply_observation_liability(&mut states);
        self.session_remaining(cost, &states, buckets())
    }

    fn apply_observation_liability(
        &self,
        states: &mut [busbar_contract::hooks::BudgetBucketState],
    ) {
        let observed = self
            .observation_view
            .read()
            .unwrap_or_else(|e| e.into_inner());
        for state in states {
            let total = observed
                .get(state.bucket_id.as_str())
                .and_then(|windows| windows.get(&state.window_start));
            if let Some(total) = total {
                let liability = total
                    .liability_nanos()
                    .ok()
                    .and_then(|n| i64::try_from(n.div_ceil(1_000)).ok())
                    .unwrap_or(i64::MAX);
                state.spend_micros_at_current_rate =
                    state.spend_micros_at_current_rate.saturating_add(
                        i64::try_from(total.spent_nanos.div_ceil(1_000)).unwrap_or(i64::MAX),
                    );
                state.remaining_micros = state
                    .remaining_micros
                    .map(|n| n.saturating_sub(liability).max(0));
            }
        }
    }

    pub(crate) fn ordinary_budget_state(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        now: u64,
    ) -> Vec<busbar_contract::hooks::BudgetBucketState> {
        let chain = match cost.chain_for(key) {
            Ok(c) => c,
            Err(group) => {
                tracing::warn!(
                    key = %key.id,
                    group = group,
                    "budget_state: cost chain unavailable for key; \
                     hooks will see an empty budget list"
                );
                return Vec::new();
            }
        };
        self.ordinary_budget_state_on(cost, &chain, now)
    }

    fn ordinary_budget_state_on(
        &self,
        cost: &crate::cost::CostBasis,
        chain: &crate::cost::Chain<'_>,
        now: u64,
    ) -> Vec<busbar_contract::hooks::BudgetBucketState> {
        self.ordinary_budget_state_buckets(cost, chain.iter().copied(), now)
    }

    fn ordinary_budget_state_buckets<'a>(
        &self,
        cost: &crate::cost::CostBasis,
        buckets: impl Iterator<Item = crate::cost::ChainBucket<'a>>,
        now: u64,
    ) -> Vec<busbar_contract::hooks::BudgetBucketState> {
        let mut out = Vec::with_capacity(buckets.size_hint().0);
        // The states of the budgets of a unit, one per (bucket, unit), go after every money row:
        // the money rows stay one per bucket in the buckets' order, which is how
        // `session_remaining` pairs a state with its bucket and how a reader finding a bucket's
        // first state finds its money row.
        let mut unit_rows = Vec::new();
        for bucket in buckets {
            let window = budget_window(bucket.window, now);
            // Each unit a budget of this bucket caps, once: its tightest budget here, its count
            // read as admission reads it ([`unit_used`]), what is left never below zero.
            let mut counted = smallvec::SmallVec::<[(&'static str, Count, Count); 2]>::new();
            let spend = {
                let map = self.budget.read(bucket.bucket_id);
                let live = map
                    .get(bucket.bucket_id)
                    .filter(|cell| cell.window_start == window);
                for (at, budget) in bucket.unit_budgets.iter().enumerate() {
                    if bucket.unit_budgets[..at]
                        .iter()
                        .any(|earlier| earlier.unit == budget.unit)
                    {
                        continue;
                    }
                    let cap = bucket.unit_budgets[at..]
                        .iter()
                        .filter(|same| same.unit == budget.unit)
                        .map(|same| same.cap)
                        .min()
                        .unwrap_or(budget.cap);
                    let used = unit_used(live, budget.unit);
                    let remaining = whole_count(cap)
                        .checked_sub(used)
                        .map_or(Count::ZERO, |left| left.max(Count::ZERO));
                    counted.push((budget.unit, used, remaining));
                }
                match live {
                    Some(cell) => cell.spend(cost, true).and_then(Money::micros_i64),
                    None => Ok(0),
                }
            };

            let (spend_micros, remaining_micros) = match spend {
                Ok(spend_micros) => (
                    spend_micros,
                    bucket.budget_cap.map(|cap| {
                        cap.saturating_mul(MICROS_PER_CENT)
                            .saturating_sub(spend_micros)
                            .max(0)
                    }),
                ),
                // Spend that cannot be priced leaves a money cap nothing (fail closed); a bucket
                // with no money cap has no money remaining to report, priced or not (an unpriced
                // unit costs nothing and is limited and budgeted by count alone).
                Err(_) => (i64::MAX, bucket.budget_cap.map(|_| 0)),
            };
            let state = busbar_contract::hooks::BudgetBucketState {
                bucket_id: bucket.bucket_id.to_string(),
                budget_group: bucket.group_name.map(String::from),
                member_set: bucket.scope.map(|s| s.value.clone()),
                spend_micros_at_current_rate: spend_micros,
                remaining_micros,
                window_start: window,
                budget_period: bucket.window.to_string(),
                unit: None,
                used: None,
                remaining: None,
            };
            // A unit's state is its bucket's, with the bucket's spend and no money remaining: a
            // budget of a unit caps a count, not money.
            unit_rows.extend(counted.iter().map(|&(unit, used, remaining)| {
                busbar_contract::hooks::BudgetBucketState {
                    remaining_micros: None,
                    unit: Some(String::from(unit)),
                    used: Some(used),
                    remaining: Some(remaining),
                    ..state.clone()
                }
            }));
            out.push(state);
        }
        out.append(&mut unit_rows);
        out
    }

    /// The group's in-flight gauge. A group admitted for the first time is keyed by the cost
    /// basis's shared name for it: the map keeps that text, never a copy.
    fn concurrent_gauge(&self, group: &Text) -> Arc<std::sync::atomic::AtomicI64> {
        if let Some(g) = self
            .concurrent
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(group.as_str())
        {
            return Arc::clone(g);
        }
        Arc::clone(
            self.concurrent
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .entry(group.clone())
                .or_default(),
        )
    }

    #[cfg(test)]
    pub fn concurrent_in_flight(&self, group: &str) -> i64 {
        self.concurrent
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(group)
            .map(|g| g.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// ATOMIC chain ADMISSION for the request path - the generic limit engine's hard-cap
    /// primitive. Resolves the key's enforcement chain ([key attribution bucket] -> the bound
    /// group's window buckets -> parent's -> ... root) and admits ONLY if EVERY limit of EVERY
    /// group in the chain admits (AND / most-restrictive). Keys carry NO limits of their own; a
    /// key with no group is authed + unlimited (its 1-bucket chain has no caps).
    ///
    /// Order of enforcement:
    /// 1. `enabled: false` anywhere in the chain FREEZES it - rejected before anything is charged.
    /// 2. `concurrent` gauges (instantaneous): each capped group's gauge is compare-and-incremented
    ///    innermost-first; on any full gauge the already-taken holds are released and the request
    ///    is rejected naming that group. The holds ride the returned [`AdmitGrant`] (RAII release).
    /// 3. Windowed limits (`requests` / a named unit / `budget`): every involved shard lock is
    ///    acquired in ASCENDING shard-index order (canonical = deadlock-free), every bucket is
    ///    CHECKED against each of its caps for its OWN current window, and only if all pass is
    ///    every bucket CHARGED one request in the SAME critical section - all-or-nothing. On any
    ///    blocked bucket NOTHING is charged, the concurrent holds are released, and the exact
    ///    blocking (group, metric, window) is named with a `Retry-After` for rolling windows.
    ///
    /// Metric semantics per bucket:
    /// - `requests`: precise - the +1 charge is synchronous with the check.
    /// - a named unit (`<unit>: N`): the cell's count of that unit of the one list (a class, or a
    ///   sum over its plane's classes, as the planes declare). BEST-EFFORT - counts land
    ///   post-response, so the cap blocks the NEXT request once the ledgered count has crossed it;
    ///   in-flight requests' counts are invisible to admissions racing them.
    /// - `budget`: derived at check time from the cell's token ledger, each era at the rate card in
    ///   force when it was earned, PLUS the flat per-request fee x its request count per
    ///   admission era; the prospective post-charge spend
    ///   (one more fee) must stay within the cap, and a bucket already at/over cap blocks. The
    ///   fee component is hard; token overshoot past a cap is bounded by the tokens of every
    ///   in-flight admitted request (as with a unit-rate cap, a hard cap would need admit-time
    ///   reservation - out of scope).
    ///
    /// SYNCHRONOUS and INFALLIBLE (in-memory cells; no store round-trip, no await). The flat fee
    /// is charged HERE (as +1 request per bucket; spend derives), so the caller must NOT re-charge
    /// in `finish`; a non-2xx outcome refunds the grant's [`FeeCharge`] via
    /// [`GovState::refund_charge`]. This allocates a handful of chain-sized scratch `Vec`s per call
    /// (`chain_for`'s two Vecs, the collected bucket slice, the shard-index/order/guard Vecs sized
    /// to the chain depth, the grant's charged cells) — there are no fixed
    /// scratch arrays; every one of these is a fresh heap allocation. What IS true: no store
    /// round-trip and no `await` anywhere on this path.
    ///
    /// PER-PLANE FEES (#47): a `member_set` qualified `"<plane>\u{1f}<set>"` is a request of THAT
    /// plane — the member set predicate reads the unqualified part — and it charges that plane's
    /// own `fees.per_request`, counted on the plane's fee lane (dated, durable, never the flat
    /// fee base). An unqualified member set names no plane and charges `per_request_fee:`.
    pub fn try_admit(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
    ) -> Result<AdmitGrant, LimitBlocked> {
        self.admit_checked(cost, key, member_set, now, None, None, true, &[])
    }

    /// Admit a unit on the budget chain its admission already resolved (SINGLE-PATH SP-AD1): it is
    /// not derived again. A `None` chain is resolved here.
    pub fn try_admit_planned(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
        chain: Option<&crate::cost::ChainPlan>,
    ) -> Result<AdmitGrant, LimitBlocked> {
        self.admit_checked(cost, key, member_set, now, chain, None, true, &[])
    }

    /// [`Self::try_admit_planned`] for a unit of work that states its estimates before the call:
    /// `estimates` is its expected count per class (the plane's names; empty = none, which admits
    /// exactly as [`Self::try_admit_planned`]). Every budget of a unit on the chain that the
    /// estimates reach RESERVES the unit's estimate of it in the bucket's window (design d), all or
    /// nothing, inside the admission's critical section and after every other check passed: an
    /// estimate that does not fit (`settled + reserved + estimate > cap`) refuses the admission
    /// exactly as a dry budget of that unit does, charging nothing. The hold rides the grant: it is
    /// given back by [`Self::record_counts_settled`] after the unit's counts are posted, and by the
    /// grant's drop on every other end.
    pub fn try_admit_estimated(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
        chain: Option<&crate::cost::ChainPlan>,
        estimates: &[(&str, Count)],
    ) -> Result<AdmitGrant, LimitBlocked> {
        self.admit_checked(cost, key, member_set, now, chain, None, true, estimates)
    }

    /// [`Self::try_admit_estimated`]; `money` false admits a counted unit
    /// ([`Self::try_admit_counted`]): its money budget is not judged, its budgets of a unit are,
    /// and they reserve its estimates as any unit's.
    pub(crate) fn try_admit_estimated_as(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
        chain: Option<&crate::cost::ChainPlan>,
        money: bool,
        estimates: &[(&str, Count)],
    ) -> Result<AdmitGrant, LimitBlocked> {
        self.admit_checked(cost, key, member_set, now, chain, None, money, estimates)
    }

    /// A counted unit (DESIGN-REFINE MONEY-DECLARED-UNITS): its route charges no money unit, so
    /// it is admitted as [`Self::try_admit_planned`] admits a unit (frozen groups, concurrency, the
    /// request and token windows, the one request it counts) with no budget judged. The flat fee is
    /// charged and handed back exactly as any unit's: the unit's fee decider refunds it at its end
    /// (its route charges no fee unit), so the unit settles at nothing.
    pub(crate) fn try_admit_counted(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
        chain: Option<&crate::cost::ChainPlan>,
    ) -> Result<AdmitGrant, LimitBlocked> {
        self.admit_checked(cost, key, member_set, now, chain, None, false, &[])
    }

    /// FEE-DEBT r1: the native ordinary admission. The funded observer reserves one target per
    /// original bucket leg before any mutation, then receives each charge marker under the same
    /// shard lock as that charge. Target refusal leaves the admission gate closed.
    #[cfg(test)]
    pub(crate) fn try_admit_observed(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
        chain: Option<&crate::cost::ChainPlan>,
        observer: &super::fee_debt::FeeDebtObserver,
    ) -> Result<AdmitGrant, super::fee_debt::ObservedAdmission> {
        self.try_admit_observed_as(cost, key, member_set, now, chain, observer, true, &[])
    }

    /// [`Self::try_admit_observed`]; `money` false admits a counted unit
    /// ([`Self::try_admit_counted`]): no budget is judged. `estimates`: the unit of work's
    /// expected count per class, reserved as [`Self::try_admit_estimated`] reserves them (empty
    /// = none, which admits exactly as before).
    pub(crate) fn try_admit_observed_as(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
        chain: Option<&crate::cost::ChainPlan>,
        observer: &super::fee_debt::FeeDebtObserver,
        money: bool,
        estimates: &[(&str, Count)],
    ) -> Result<AdmitGrant, super::fee_debt::ObservedAdmission> {
        let (plane, set) = split_plane_lane(member_set);
        let resolved = cost
            .chain_carried(key, chain)
            .map_err(crate::cold::governance::state::state_missing_group)
            .map_err(super::fee_debt::ObservedAdmission::Blocked)?;
        // The observer may walk the applicable buckets more than once; `prepare` takes a
        // cloneable iterator, which the carried chain's own iterator is not.
        // Each leg is named by the cost scheme's shared name for its bucket; the key's own bucket
        // by the key's id, made shared text once, here.
        let mut applicable: smallvec::SmallVec<[Text; 16]> = smallvec::SmallVec::new();
        for bucket in resolved.iter() {
            if bucket.applies_to(plane, set) {
                applicable.push(match bucket.bucket_text {
                    Some(name) => name.clone(),
                    None => crate::cold::governance::state::state_key_bucket_name(bucket.bucket_id),
                });
            }
        }
        observer
            .prepare(self, applicable.iter().cloned())
            .map_err(super::fee_debt::ObservedAdmission::Observer)?;
        self.admit_checked(
            cost,
            key,
            member_set,
            now,
            chain,
            Some(observer),
            money,
            estimates,
        )
        .map_err(super::fee_debt::ObservedAdmission::Blocked)
    }

    /// `money`: the unit's route charges a money unit, so its budget is judged; a counted unit's
    /// is not (DESIGN-REFINE MONEY-DECLARED-UNITS). Everything else is judged and charged alike.
    /// `estimates`: the unit of work's expected count per class ([`Self::try_admit_estimated`]);
    /// empty reserves nothing.
    fn admit_checked(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
        carried: Option<&crate::cost::ChainPlan>,
        observer: Option<&super::fee_debt::FeeDebtObserver>,
        money: bool,
        estimates: &[(&str, Count)],
    ) -> Result<AdmitGrant, LimitBlocked> {
        // The estimates are judged on the qualified member set's plane: a sum is its plane's.
        let estimate_lane = member_set;
        let (plane, set) = split_plane_lane(member_set);

        let chain = cost
            .chain_carried(key, carried)
            .map_err(crate::cold::governance::state::state_missing_group)?;

        // Chains are a handful of buckets deep: the admission scratch lives on the stack.
        let mut buckets: ChainScratch<&crate::cost::ChainBucket<'_>> = ChainScratch::new();
        buckets.extend(chain.iter().filter(|b| b.applies_to(plane, set)));
        let groups = cost.groups();

        // A recovered unit may have sent only part of its raw custody. Admit against exact
        // hydrated rows only after that custody settles and its targets have been refreshed.
        for bucket in &buckets {
            let window = budget_window(bucket.window, now);
            if self.unresolved_unit_target(bucket.bucket_id, window) {
                return Err(bucket_refusal(bucket, "budget", None, None, None));
            }
        }
        #[cfg(test)]
        admit_pause::reached();

        for &gi in chain.group_indices() {
            if !groups[gi].enabled {
                return Err(LimitBlocked::Disabled(groups[gi].name_text.clone()));
            }
        }

        let mut grant = AdmitGrant::default();
        // SHUTDOWN-HANG F4a: closed, then the terminal-backlog cap, then the live count. Every
        // later refusal drops the grant and with it this count, so a refusal never leaks one.
        grant.hold = Some(self.admissions.enter()?);
        for &gi in chain.group_indices() {
            let Some(cap) = groups[gi].concurrent_cap else {
                continue;
            };
            let gauge = self.concurrent_gauge(&groups[gi].name_text);
            let cap = i64::try_from(cap).unwrap_or(i64::MAX);
            let admitted = gauge
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    (v < cap).then_some(v + 1)
                })
                .is_ok();
            if !admitted {
                drop(grant);
                return Err(LimitBlocked::Limit {
                    group: groups[gi].name_text.clone(),
                    metric: "concurrent",
                    window: None,
                    scope: None,
                    downgrade_to: None,
                    retry_after: None,
                    of: None,
                });
            }
            grant.gauges.push(gauge);
        }

        let fee = cost.request_fee_on(plane);
        let n = buckets.len();
        let mut shard_idx: ChainScratch<usize> = ChainScratch::new();
        shard_idx.extend(
            buckets
                .iter()
                .map(|bucket| self.budget.shard_index(bucket.bucket_id)),
        );
        // The distinct shards in ascending index order (the canonical, deadlock-free lock order):
        // one bit per shard, so the order needs no sort and the duplicates fold away.
        let mut pending_shards = shard_idx.iter().fold(0u64, |mask, &sh| mask | (1u64 << sh));
        let mut guards: ChainScratch<Option<std::sync::RwLockWriteGuard<'_, _>>> =
            ChainScratch::new();
        guards.resize_with(n, || None);
        let mut guard_shards: ChainScratch<usize> = ChainScratch::from_elem(usize::MAX, n);
        let mut g = 0usize;
        while pending_shards != 0 {
            let sh = pending_shards.trailing_zeros() as usize;
            pending_shards &= pending_shards - 1;
            // No housekeeping here: the usage writer's tick sweeps (`sweep_budgets`).
            guards[g] = Some(self.budget.shard_at(sh).write());
            guard_shards[g] = sh;
            g += 1;
        }
        let guard_for = |shards: &[usize], target: usize| -> usize {
            shards[..g]
                .iter()
                .position(|&sh| sh == target)
                .expect("every bucket's shard was acquired")
        };

        // One fee request on a plane's fee lane: the unit map is built once per process.
        static PER_REQUEST_ONE: std::sync::OnceLock<BTreeMap<String, Count>> =
            std::sync::OnceLock::new();
        let one =
            PER_REQUEST_ONE.get_or_init(crate::cold::governance::state::state_per_request_one);
        grant.charge.lane = (!plane.is_empty()).then(|| plane_fee_lane(plane));
        let plane_fee = grant.charge.lane.as_deref();
        for (bi, bucket) in buckets.iter().enumerate() {
            let gi = guard_for(&guard_shards, shard_idx[bi]);
            let window = budget_window(bucket.window, now);
            let map = guards[gi].as_deref().expect("guard held");
            let current = map.get(bucket.bucket_id);
            if let (Some(lane), Some(cell)) =
                (plane_fee, current.filter(|c| c.window_start >= window))
            {
                if cell.check_accrual(lane, one).is_err()
                    || cell
                        .correction
                        .as_deref()
                        .is_some_and(|branch| branch.accepted.check_accrual(lane, one).is_err())
                {
                    return Err(bucket_refusal(bucket, "budget", None, None, None));
                }
            }
            if bucket.requests_cap.is_none()
                && bucket.unit_caps.is_empty()
                && bucket.unit_budgets.is_empty()
                && bucket.budget_cap.is_none()
            {
                continue;
            }

            if let Some(block) = bucket_blocked(bucket, current, window, cost, fee, money) {
                drop(guards);
                drop(grant);
                return Err(bucket_refusal(
                    bucket,
                    block.metric,
                    block.of,
                    block.downgrade(bucket),
                    super::window_end(bucket.window, now).map(|end| end.saturating_sub(now).max(1)),
                ));
            }
            // FLEET-EXACT (BUDGET-FLEET-CAP): on a shared store this node also spends only the
            // credit the fleet granted it. A lease short of fleet credit waits out the window; a
            // lease this node could not top up (the store failed) carries no retry time. A
            // shortfall on a budget of a unit is that budget's refusal, as on one node.
            if let Err(short) =
                self.fleet
                    .check(bucket, map.get(bucket.bucket_id), window, cost, fee)
            {
                drop(guards);
                drop(grant);
                let block = fleet_block(bucket, short.metric);
                return Err(bucket_refusal(
                    bucket,
                    block.metric,
                    block.of,
                    block.downgrade(bucket).filter(|_| short.exhausted),
                    if short.exhausted {
                        super::window_end(bucket.window, now)
                            .map(|end| end.saturating_sub(now).max(1))
                    } else {
                        None
                    },
                ));
            }
        }

        // RESERVE (design d): every check passed, and every shard guard is still held, so each
        // leg's settled count is read under the lock that guards it and the holds are taken in
        // the same critical section. No estimate: nothing is read and nothing is held.
        if !estimates.is_empty() {
            let mut legs = LegScratch::new();
            let mut named = LegNames::new();
            for (bi, bucket) in buckets.iter().enumerate() {
                if bucket.unit_budgets.is_empty() {
                    continue;
                }
                let gi = guard_for(&guard_shards, shard_idx[bi]);
                let map = guards[gi].as_deref().expect("guard held");
                if let Err(unit) = unit_legs(
                    bucket,
                    bi,
                    map.get(bucket.bucket_id),
                    budget_window(bucket.window, now),
                    estimate_lane,
                    estimates,
                    &mut legs,
                    &mut named,
                ) {
                    drop(guards);
                    drop(grant);
                    return Err(unit_budget_refusal(bucket, unit, now));
                }
            }
            if !legs.is_empty() {
                match self.unit_windows.reserve(&legs) {
                    Ok(hold) => *grant.unit_hold() = Some(hold),
                    Err(refused) => {
                        let (bi, unit) = named[refused.leg];
                        drop(guards);
                        drop(grant);
                        return Err(unit_budget_refusal(buckets[bi], unit, now));
                    }
                }
            }
        }

        // The marks were read above before any guard. A terminal checkpoint that failed to apply
        // since then left its counts out of the cells and marked its targets before its unit's
        // hold could go back (by `settle_unit_hold` under these guards, or by the grant's drop
        // under the hold table's lock, which the reservation above took after it). So a window
        // judged here without that hold carries the mark: read again, still under every guard
        // and before anything is charged. A refusal drops the grant, and its hold with it.
        for bucket in &buckets {
            let window = budget_window(bucket.window, now);
            if self.unresolved_unit_target(bucket.bucket_id, window) {
                drop(guards);
                drop(grant);
                return Err(bucket_refusal(bucket, "budget", None, None, None));
            }
        }

        let era = BudgetEra::at(crate::rate_apply::era_at(wall_ms()), now);

        grant.charge.era = era;
        grant.charge.chain = Some(chain.plan(carried));

        for (bi, bucket) in buckets.iter().enumerate() {
            let gi = guard_for(&guard_shards, shard_idx[bi]);
            let window = budget_window(bucket.window, now);
            let map = guards[gi].as_deref_mut().expect("guard held");
            // The map's own key names the cell the fee reaches: shared with the charge below,
            // never copied. A bucket charged for the first time is keyed here, once.
            let (name, cell) = match map
                .get_key_value(bucket.bucket_id)
                .map(|(name, _)| name.clone())
            {
                Some(name) => {
                    let cell = map
                        .get_mut(bucket.bucket_id)
                        .expect("found under this shard lock");
                    if window > cell.window_start {
                        cell.roll(window);
                    }
                    (name, cell)
                }
                None => {
                    // A group bucket is keyed by the cost scheme's shared name for it; the key's
                    // own bucket by the key's id, made shared text once, here.
                    let name = match bucket.bucket_text {
                        Some(name) => name.clone(),
                        None => {
                            crate::cold::governance::state::state_key_bucket_name(bucket.bucket_id)
                        }
                    };
                    let cell = map
                        .entry(name.clone())
                        .or_insert_with(|| BudgetCell::fresh(window));
                    (name, cell)
                }
            };
            cell.mutate(|cell| {
                if let Some(group) = bucket.group_name {
                    if !cell.group_owners.contains(group) {
                        crate::cold::governance::state::state_owner_first(
                            &mut cell.group_owners,
                            group,
                        );
                    }
                }
                cell.requests = cell.requests.saturating_add(1);
                if let Some(lane) = plane_fee {
                    cell.add_checked_cohort(lane, era, one);
                } else {
                    cell.billable_requests = cell.billable_requests.saturating_add(1);
                    cell.fee_eras.charge(era);
                }
                cell.dirty = true;
                cell.last_touch = now;
            });
            if let Some(observer) = observer {
                Self::fee_marker(&self.fee_debt, observer, bi, bucket.bucket_id, cell, true);
            }

            let reached = (name, cell.window_start);
            grant.charge.cells.push(reached);
        }
        // M10 dark seam (designer ruling M10-RT-FINDINGS B): the charge is in memory only here.
        // The grant carries it by value; its end (`AdmitGrant::drop`, when the admission's last
        // unit finishes) reports it into that unit's ONE end tail, netted with every refund and
        // release, so a crash before the end never bills it.
        Ok(grant)
    }

    /// RETRY (design d): the admitted unit of work tries again with new `estimates`, so its one
    /// hold on capped windows becomes exactly what they reach in `now`'s windows, judged as if its
    /// present hold were already given back, all or nothing (`UnitHold::resize`). The unit never
    /// holds its estimate twice, however often it retries. Every leg's settled count is read and
    /// the hold resized under the write guards of the shards of the buckets it reaches, taken in
    /// ascending order as admission takes them. Refused, the present hold stands unchanged and
    /// the retry is refused exactly as a dry budget of the unit that did not fit. A grant that
    /// held nothing reserves afresh. Nothing is charged: the unit was admitted once.
    pub fn resize_unit_hold(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        grant: &AdmitGrant,
        member_set: &str,
        now: u64,
        estimates: &[(&str, Count)],
    ) -> Result<(), LimitBlocked> {
        let estimate_lane = member_set;
        let (plane, set) = split_plane_lane(member_set);
        let chain = cost
            .chain_carried(key, grant.charge().chain())
            .map_err(crate::cold::governance::state::state_missing_group)?;
        let mut buckets: ChainScratch<&crate::cost::ChainBucket<'_>> = ChainScratch::new();
        buckets.extend(
            chain
                .iter()
                .filter(|b| b.applies_to(plane, set) && !b.unit_budgets.is_empty()),
        );
        // The distinct shards in ascending index order (admission's canonical lock order).
        let pending_shards = buckets.iter().fold(0u64, |mask, bucket| {
            mask | (1u64 << self.budget.shard_index(bucket.bucket_id))
        });
        let mut guards: ChainScratch<(usize, std::sync::RwLockWriteGuard<'_, _>)> =
            ChainScratch::new();
        let mut left = pending_shards;
        while left != 0 {
            let sh = left.trailing_zeros() as usize;
            left &= left - 1;
            guards.push((sh, self.budget.shard_at(sh).write()));
        }
        let mut legs = LegScratch::new();
        let mut named = LegNames::new();
        for (bi, bucket) in buckets.iter().enumerate() {
            let shard = self.budget.shard_index(bucket.bucket_id);
            let map = guards
                .iter()
                .find(|(sh, _)| *sh == shard)
                .map(|(_, guard)| &**guard)
                .expect("every bucket's shard was acquired");
            if let Err(unit) = unit_legs(
                bucket,
                bi,
                map.get(bucket.bucket_id),
                budget_window(bucket.window, now),
                estimate_lane,
                estimates,
                &mut legs,
                &mut named,
            ) {
                return Err(unit_budget_refusal(bucket, unit, now));
            }
        }
        // FAIL CLOSED, as admission: a window a terminal checkpoint failed to apply to is short of
        // that unit's counts, so no hold grows on it. Read under the guards judged under; a hold
        // kept or shrunk cannot pass a cap and is resized as before. Refused, the hold stands.
        {
            let held = grant.unit_hold();
            for (at, leg) in legs.iter().enumerate() {
                let mut asked = Ok(Count::ZERO);
                for same in legs.iter().filter(|same| same.cell == leg.cell) {
                    asked = asked.and_then(|sum: Count| sum.checked_add(same.estimate));
                }
                let holding = held
                    .as_ref()
                    .map_or(Count::ZERO, |hold| hold.held(&leg.cell));
                let grows = !matches!(asked, Ok(asked) if asked <= holding);
                let (bi, _) = named[at];
                if grows && self.unresolved_unit_target(buckets[bi].bucket_id, leg.cell.window) {
                    return Err(bucket_refusal(buckets[bi], "budget", None, None, None));
                }
            }
        }
        let mut held = grant.unit_hold();
        // Taken out and put back under the grant's lock: no one sees the grant without its hold.
        let resized = match held.take() {
            Some(mut hold) => {
                let resized = hold.resize(&legs);
                *held = Some(hold);
                resized
            }
            None if legs.is_empty() => Ok(()),
            None => self
                .unit_windows
                .reserve(&legs)
                .map(|hold| *held = Some(hold)),
        };
        drop(held);
        resized.map_err(|refused| {
            let (bi, unit) = named[refused.leg];
            unit_budget_refusal(buckets[bi], unit, now)
        })
    }

    /// SETTLED (design d): the admission's every count is posted (the unit's and each child's
    /// sharing its grant), so its hold on capped windows is given back, under the write guards of
    /// the shards of every bucket of its chain that carries a budget of a unit (the cells it can
    /// hold), taken in ascending order as admission takes them: no admission reads a window with
    /// the hold gone and the counts not yet there. The caller posted every count first. The
    /// admission's last unit normally gave the hold back in the step that posted its counts
    /// (`AdmitGrant::give_back_units`); this gives back what is left when the admission's last
    /// participant ends without having done so. A grant holding nothing takes no guard. A chain
    /// that no longer resolves gives the hold back unguarded: its counts were posted to the key's
    /// own bucket, never to a held window.
    pub(crate) fn settle_unit_hold(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        grant: &AdmitGrant,
        member_set: &str,
    ) {
        // Read and let go before any guard is taken: the grant's lock is never held around one.
        if grant
            .unit_hold()
            .as_ref()
            .is_none_or(super::unit_window::UnitHold::is_empty)
        {
            return;
        }
        let (plane, set) = split_plane_lane(member_set);
        let Ok(chain) = cost.chain_carried(key, grant.charge().chain()) else {
            let hold = grant.unit_hold().take();
            drop(hold);
            return;
        };
        let shards = chain
            .iter()
            .filter(|b| b.applies_to(plane, set) && !b.unit_budgets.is_empty())
            .fold(0u64, |mask, bucket| {
                mask | (1u64 << self.budget.shard_index(bucket.bucket_id))
            });
        let mut guards: ChainScratch<std::sync::RwLockWriteGuard<'_, _>> = ChainScratch::new();
        let mut left = shards;
        while left != 0 {
            let sh = left.trailing_zeros() as usize;
            left &= left - 1;
            guards.push(self.budget.shard_at(sh).write());
        }
        let hold = grant.unit_hold().take();
        if let Some(hold) = hold {
            hold.release();
        }
        drop(guards);
    }

    /// THE DOWNGRADE READ (`on_exhaust: downgrade`, docs/configuration.md "Budgets that teach").
    /// The member set a unit of plane instance `plane` routed over `set` (the two halves of
    /// admission's qualified `"<plane>\u{1f}<set>"`, passed apart so no caller joins them)
    /// would be re-admitted through: `Some(downgrade_to)` exactly when admission on `set` would
    /// refuse it on a budget limit that declared a downgrade, judged by admission's own rule
    /// ([`bucket_blocked`], then the fleet check [`super::fleet_cap::FleetCaps::check`] once the
    /// fleet answered exhausted; the first blocking bucket in chain order, fee included) in the
    /// window `now` names. It changes nothing: the unit's walk is resolved on the answer before its
    /// hooks and its money, and its one admission (on the member set chosen) still judges every
    /// limit.
    /// A block on any other metric, a spend that cannot be derived, a missing group, or no block
    /// at all is `None`: the unit stays on its member set and admission answers it.
    pub fn budget_downgrade(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        plane: &str,
        set: &str,
        now: u64,
    ) -> Option<Text> {
        let chain = cost.chain_carried(key, None).ok()?;
        let fee = cost.request_fee_on(plane);
        for bucket in chain.iter().filter(|b| b.applies_to(plane, set)) {
            if bucket.requests_cap.is_none()
                && bucket.unit_caps.is_empty()
                && bucket.unit_budgets.is_empty()
                && bucket.budget_cap.is_none()
            {
                continue;
            }
            let window = budget_window(bucket.window, now);
            let cells = self.budget.read(bucket.bucket_id);
            if let Some(block) =
                bucket_blocked(bucket, cells.get(bucket.bucket_id), window, cost, fee, true)
            {
                return block.downgrade(bucket).cloned();
            }
            // FLEET-EXACT (BUDGET-FLEET-CAP): admission's own fleet check, read the way
            // admission reads it: a budget the fleet has spent downgrades here too, so the walk
            // is re-routed up front instead of refused (nothing re-admits a refusal through the
            // `downgrade_to` it names).
            if let Err(short) =
                self.fleet
                    .check(bucket, cells.get(bucket.bucket_id), window, cost, fee)
            {
                return fleet_block(bucket, short.metric)
                    .downgrade(bucket)
                    .filter(|_| short.exhausted)
                    .cloned();
            }
        }
        None
    }

    /// THE CHILD'S BUDGET READ. A native child shares its parent's admission: it counts no
    /// request, charges no fee and takes no concurrency hold, so of [`Self::try_admit`]'s checks
    /// only the budget applies to it. v1.5.5 refused a child nested after its parent's budget was
    /// spent (429 over_budget) and charged it nothing. This reads the same cells by the same rule
    /// as admission (the spend has reached the cap, or cannot be derived) with no fee added, in
    /// the window `now` names, and changes nothing. On a shared store a budget whose fleet credit
    /// this node has spent is spent too, money or a unit's. `None`: the budget is not spent.
    pub fn budget_spent(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
    ) -> Option<LimitBlocked> {
        let (plane, set) = split_plane_lane(member_set);
        let chain = match cost.chain_carried(key, None) {
            Ok(chain) => chain,
            Err(missing) => {
                return Some(crate::cold::governance::state::state_missing_group(missing))
            }
        };
        for bucket in chain.iter().filter(|b| b.applies_to(plane, set)) {
            // A budget of a unit refuses a child once the unit's settled count reaches its cap,
            // by admission's rule ([`dry_unit_budget`]).
            if !bucket.unit_budgets.is_empty() {
                let window = budget_window(bucket.window, now);
                let cells = self.budget.read(bucket.bucket_id);
                let live = (cells.get(bucket.bucket_id)).filter(|cell| cell.window_start >= window);
                // FLEET-EXACT (BUDGET-FLEET-CAP): or once this node's fleet credit on the budget
                // is spent, as for the money budget below.
                let spent = dry_unit_budget(bucket, live).or_else(|| {
                    self.fleet
                        .unit_budget_spent(bucket, cells.get(bucket.bucket_id), window, cost)
                });
                if let Some(unit) = spent {
                    return Some(bucket_refusal(
                        bucket,
                        "budget",
                        Some(unit),
                        None,
                        super::window_end(bucket.window, now)
                            .map(|end| end.saturating_sub(now).max(1)),
                    ));
                }
            }
            let Some(cap) = bucket.budget_cap else {
                continue;
            };
            let window = budget_window(bucket.window, now);
            let cells = self.budget.read(bucket.bucket_id);
            // FLEET-EXACT (BUDGET-FLEET-CAP): a child is refused once this node's fleet credit
            // on the budget is spent, as one node refuses it once its own spend reaches the cap.
            if self
                .fleet
                .budget_spent(bucket, cells.get(bucket.bucket_id), window, cost)
            {
                return Some(bucket_refusal(
                    bucket,
                    "budget",
                    None,
                    None,
                    super::window_end(bucket.window, now).map(|end| end.saturating_sub(now).max(1)),
                ));
            }
            let Some(cell) = cells
                .get(bucket.bucket_id)
                .filter(|cell| cell.window_start >= window)
            else {
                continue;
            };
            let derived = cell
                .spend(cost, true)
                .and_then(Money::minor_i64)
                .and_then(|before| match &cell.correction {
                    Some(branch) => branch
                        .accepted
                        .spend(cost, true)
                        .and_then(Money::minor_i64)
                        .map(|after| before.max(after)),
                    None => Ok(before),
                });
            // A spend that cannot be derived refuses, as it does at admission.
            if derived.map_or(true, |spent| spent >= cap) {
                return Some(bucket_refusal(
                    bucket,
                    "budget",
                    None,
                    None,
                    super::window_end(bucket.window, now).map(|end| end.saturating_sub(now).max(1)),
                ));
            }
        }
        None
    }

    pub fn refund_charge(&self, charge: &FeeCharge) {
        self.refund_charge_observed(charge, None);
    }

    /// The actual refund mutations; each publishes its original marker under the same lock.
    pub(crate) fn refund_charge_observed(
        &self,
        charge: &FeeCharge,
        observer: Option<&super::fee_debt::FeeDebtObserver>,
    ) {
        // M10 dark seam: every leg's change is ONE tail (the open unit end's, else one of its own;
        // off until SW).
        let _tail = super::batch::seam::grouped();
        let lane = charge.lane.as_deref().map(|l| (l, PER_REQUEST));
        for (leg, (bucket_id, window)) in charge.cells.iter().enumerate() {
            let mut map = self.budget.write(bucket_id);
            let Some(cell) = map.get_mut(bucket_id) else {
                if let Some(observer) = observer {
                    observer.unresolved();
                }
                continue;
            };
            if let Some(observer) = observer {
                let charged = observer.charged_leg(leg);
                if charged
                    .as_ref()
                    .is_none_or(|(bucket, paid_window, incarnation)| {
                        bucket != bucket_id
                            || *paid_window != Some(*window)
                            || *incarnation != cell.fee_incarnation
                            || cell.window_start < *window
                    })
                {
                    observer.unresolved();
                    continue;
                }
            }
            // M10 dark seam: the refund as applied (a clamp adds nothing; off until SW).
            let before = if super::batch::seam::building() {
                Some(super::batch::build::FeeLeg::of(cell, lane, charge.era))
            } else {
                None
            };
            cell.mutate(|cell| {
                if cell.window_start == *window {
                    refund_in_place(cell, lane, charge.era);
                } else if cell.window_start > *window {
                    // A refund into a rolled window runs only for a request that failed.
                    let (plain, dated) =
                        crate::cold::governance::state::state_refund_debt(lane, charge.era);
                    cell.park_eras(*window, dated);
                    cell.park(*window, plain);
                    cell.dirty = true;
                }
            });
            if let Some(before) = before {
                let after = super::batch::build::FeeLeg::of(cell, lane, charge.era);
                let (bucket, window, start) = (bucket_id.as_str(), *window, cell.window_start);
                super::batch::seam::add(|tail| {
                    if start == window {
                        super::batch::build::refunded(
                            tail, bucket, window, lane, charge.era, before, after,
                        )
                    } else if start > window {
                        super::batch::build::refund_parked(tail, bucket, window, lane, charge.era)
                    } else {
                        Ok(())
                    }
                });
            }
            Self::fee_refund_marker(observer, bucket_id, *window, cell);
        }
    }

    pub fn release_request(&self, charge: &FeeCharge) {
        self.release_request_observed(charge, None);
    }

    pub(crate) fn release_request_observed(
        &self,
        charge: &FeeCharge,
        observer: Option<&super::fee_debt::FeeDebtObserver>,
    ) {
        // M10 dark seam: every leg's change is ONE tail (the open unit end's, else one of its own;
        // off until SW).
        let _tail = super::batch::seam::grouped();
        for (bucket_id, window) in &charge.cells {
            let mut map = self.budget.write(bucket_id);
            let Some(cell) = map.get_mut(bucket_id) else {
                if let Some(observer) = observer {
                    observer.unresolved();
                }
                continue; // swept: nothing in memory holds the count any more
            };
            // M10 dark seam: the release as applied (a zero count adds nothing; off until SW).
            let before = if super::batch::seam::building() {
                Some(super::batch::build::FeeLeg::of(cell, None, charge.era))
            } else {
                None
            };
            cell.mutate(|cell| {
                if cell.window_start == *window {
                    cell.requests = cell.requests.saturating_sub(1);
                    cell.dirty = true;
                } else if cell.window_start > *window {
                    cell.park(
                        *window,
                        ExactUsageDelta {
                            requests: -1,
                            billable_requests: 0,
                            lanes: Vec::new(),
                        },
                    );
                    cell.dirty = true;
                }
            });
            if let Some(before) = before {
                let after = super::batch::build::FeeLeg::of(cell, None, charge.era);
                let (bucket, window, start) = (bucket_id.as_str(), *window, cell.window_start);
                if start >= window {
                    super::batch::seam::add(|tail| {
                        super::batch::build::released(
                            tail,
                            bucket,
                            window,
                            before,
                            after,
                            start > window,
                        )
                    });
                }
            }
            Self::fee_refund_marker(observer, bucket_id, *window, cell);
        }
    }

    /// Publish one original marker for an observed mutation, under the caller's shard lock.
    /// The incarnation is minted here for the actual installed cell; the sequence is checked.
    /// Correction mirroring receives the same fields through `mutate`, so one logical mutation
    /// publishes exactly one marker.
    fn fee_marker(
        producer: &super::fee_debt::FeeDebtProducer,
        observer: &super::fee_debt::FeeDebtObserver,
        leg: usize,
        bucket: &str,
        cell: &mut BudgetCell,
        obligate: bool,
    ) {
        let incarnation = match cell.fee_incarnation {
            0 => producer.next_incarnation(),
            held => Some(held),
        };
        let sequence = cell.fee_sequence.checked_add(1);
        let obligations = if obligate {
            cell.fee_obligations.checked_add(1)
        } else {
            Some(cell.fee_obligations)
        };
        let (Some(incarnation), Some(sequence), Some(obligations)) =
            (incarnation, sequence, obligations)
        else {
            observer.unresolved();
            return;
        };
        cell.mutate(|cell| {
            cell.fee_incarnation = incarnation;
            cell.fee_sequence = sequence;
            cell.fee_obligations = obligations;
        });
        observer.mark(leg, bucket, incarnation, cell.window_start, sequence);
    }

    /// A refund or release marker on the exact original (bucket, window) target. A cell that is
    /// no longer the charged incarnation, or a target this observer never charged, is unresolved.
    fn fee_refund_marker(
        observer: Option<&super::fee_debt::FeeDebtObserver>,
        bucket: &str,
        window: u64,
        cell: &mut BudgetCell,
    ) {
        let Some(observer) = observer else {
            return;
        };
        let Some(leg) = observer.leg(bucket, window) else {
            observer.unresolved();
            return;
        };
        let Some(sequence) = cell.fee_sequence.checked_add(1) else {
            observer.unresolved();
            return;
        };
        let incarnation = cell.fee_incarnation;
        if incarnation == 0 {
            observer.unresolved();
            return;
        }
        cell.mutate(|cell| cell.fee_sequence = sequence);
        // The marker keeps the original target window even when the debt parked as rolled.
        observer.mark(leg, bucket, incarnation, window, sequence);
    }

    /// Release one observer target's eviction obligation on the exact original cell.
    pub(crate) fn release_fee_obligation(&self, bucket: &str, incarnation: u64) {
        let mut map = self.budget.write(bucket);
        let Some(cell) = map.get_mut(bucket) else {
            return;
        };
        if cell.fee_incarnation != incarnation {
            return;
        }
        let obligations = cell.fee_obligations.saturating_sub(1);
        cell.mutate(|cell| cell.fee_obligations = obligations);
    }

    /// This GovState with its trusted native fee-debt observer owner (the Node book), held
    /// weakly. Given by value while the state is built, before it is shared, so every capture
    /// it ever offers has the owner; there is no later bind.
    #[must_use]
    /// Marks this state as running on the process table of a config that names no `store:` (UD-09).
    pub fn names_no_store(mut self) -> Self {
        self.storeless = true;
        self
    }

    /// Whether the config names no `store:`, so nothing kept here outlives this process (UD-09).
    pub fn is_storeless(&self) -> bool {
        self.storeless
    }

    pub fn with_fee_debt_owner(
        mut self,
        owner: std::sync::Weak<dyn super::fee_debt::FeeDebtAssociate>,
    ) -> Self {
        self.fee_debt.association = Some(owner);
        self
    }

    pub fn refund_fee_unit(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
        fee_unit: &str,
    ) {
        self.refund_fee_unit_in_era(cost, key, member_set, now, fee_unit, None);
    }

    pub fn refund_fee_unit_in_era(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        member_set: &str,
        now: u64,
        fee_unit: &str,
        era: Option<RawRateEra>,
    ) {
        // M10 dark seam: every leg's change is ONE tail (the open unit end's, else one of its own;
        // off until SW).
        let _tail = super::batch::seam::grouped();
        // The plane's fee lane is the qualified member set's own leading `"<plane>\u{1f}"`,
        // borrowed.
        let Some(fee_lane) = fee_lane_of(member_set) else {
            return;
        };
        let (plane, set) = split_plane_lane(member_set);
        let lane = (fee_lane, fee_unit);
        let Ok(chain) = cost.chain_for(key) else {
            self.refund_bucket(&key.id, super::WINDOW_TOTAL, now, lane, era);
            return;
        };

        for bucket in chain.iter().filter(|b| b.applies_to(plane, set)) {
            self.refund_bucket(bucket.bucket_id, bucket.window, now, lane, era);
        }
    }

    fn refund_bucket(
        &self,
        bucket_id: &str,
        budget_period: &str,
        now: u64,
        (lane, unit): (&str, &str),
        era: Option<RawRateEra>,
    ) {
        let day = metering_bucket(now);
        let window = budget_window(budget_period, now);
        let mut map = self.budget.write(bucket_id);
        if let Some(cell) = map.get_mut(bucket_id) {
            // M10 dark seam: the unit taken back as applied, per cohort (a clamp adds nothing;
            // off until SW).
            let before = super::batch::seam::building()
                .then(|| super::batch::build::UnitLeg::of(cell, window, lane, unit));
            cell.mutate(|cell| {
                if cell.window_start == window {
                    let held = (cell.lanes.iter_mut())
                        .filter(|m| {
                            &*m.lane == lane
                                && m.day == Some(day)
                                && era.is_none_or(|era| m.era == era)
                                && m.cur.get(unit).is_some_and(|n| *n >= Count::ONE)
                        })
                        .max_by_key(|m| m.era);
                    if let Some(m) = held {
                        take_one(&mut m.cur, unit);
                    }
                    cell.dirty = true;
                } else if cell.window_start > window {
                    // Without a charge witness the synchronous compatibility API can return
                    // only a unit still represented in this window's parked balances.
                    let plain_available = cell
                        .rolled
                        .iter()
                        .filter(|(at, _)| *at == window)
                        .flat_map(|(_, debt)| debt.lanes())
                        .any(|row| {
                            row.lane() == lane
                                && row
                                    .usage_units
                                    .get(unit)
                                    .is_some_and(|count| *count >= Count::ONE.micros())
                        });
                    if !plain_available {
                        return;
                    }
                    let paid = cell
                        .rolled_eras
                        .iter()
                        .filter(|(at, _)| *at == window)
                        .flat_map(|(_, debt)| debt.lanes())
                        .filter_map(|row| {
                            let (tag, name) = row.lane().split_once(ERA_LANE_SEP)?;
                            if name != lane
                                || row.usage_units.get(unit).copied().unwrap_or_default()
                                    < Count::ONE.micros()
                            {
                                return None;
                            }
                            let cohort = parse_cohort_tag(tag).ok()??;
                            (cohort.day == Some(day)
                                && era.is_none_or(|required| required == cohort.raw))
                            .then_some(cohort)
                        })
                        .max();
                    if let Some(paid) = paid {
                        let (plain, dated) = crate::cold::governance::state::state_refund_debt(
                            Some((lane, unit)),
                            paid,
                        );
                        park_window(&mut cell.rolled, window, plain);
                        park_window(&mut cell.rolled_eras, window, dated);
                        cell.dirty = true;
                    }
                }
            });
            if let Some(before) = before {
                let after = super::batch::build::UnitLeg::of(cell, window, lane, unit);
                super::batch::seam::add(|tail| {
                    super::batch::build::unit_refunded(
                        tail, bucket_id, window, lane, unit, &before, &after,
                    )
                });
            }
        }
    }

    pub async fn flush_budgets(&self) -> usize {
        self.flush_budgets_inner(false).await
    }

    /// The budget tables' housekeeping, run on the usage writer's tick right after its flush:
    /// every shard, one lock at a time, releases each cell that holds nothing unwritten and whose
    /// window has passed (`state_sweep_budget_shard`). A quiet shard is swept like a busy one, and
    /// no admission pays for it.
    pub fn sweep_budgets(&self, cost: &crate::cost::CostBasis, now: u64) {
        for mut map in self.budget.sweep_each() {
            crate::off_path::governance::state::state_sweep_budget_shard(&mut map, cost, now);
        }
    }

    pub async fn flush_budgets_final(&self) -> usize {
        self.flush_budgets_inner(true).await
    }

    async fn flush_budgets_inner(&self, shutdown: bool) -> usize {
        let runner = match self.budget_flush_runner.enter(shutdown).await {
            Ok(runner) => runner,
            Err(message) => {
                if shutdown {
                    diag_error!(BUDGET_FLUSH_PARTIAL_FAILURE, error = message, "{message}");
                }
                return 0;
            }
        };
        runner
            .scope(async {
                let _ = self.settle_ticket_operations().await;
                let mut errors = self.retry_usage_corrections().await;
                if self.recovery_enabled() {
                    if let Err(error) = self.resume_raw_recovery().await {
                        errors.push(rendered_error(std::convert::identity, error));
                    }
                }

                let foreign_settled = self.capture_foreign_settled_snapshot().await;
                // One flag swap per tick selects the shards written since the last tick (W6). Pass 2
                // walks those again plus any written during the await between the passes, so a
                // shard pass 1 selected is never dropped. Shutdown and the backstop walk them all.
                let backstop = !shutdown && self.budget.backstop_due(crate::store::monotonic_ns());
                let flagged = self.budget.take_flags();
                let mask1 = if shutdown || backstop {
                    ALL_SHARDS
                } else {
                    flagged
                };
                // The first walk keeps no flight: the flight table holds each one, and the resume
                // below reads them from it.
                for (index, mut map) in self.budget.write_masked(mask1) {
                    let unflagged = backstop && flagged & (1u64 << index) == 0;
                    for (id, cell) in map.iter_mut() {
                        #[cfg(test)]
                        self.budget
                            .flush_cells_visited
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if cell.dirty {
                            if unflagged {
                                report_unflagged_dirty_cell(id);
                            }
                            self.capture_budget_flushes(
                                id,
                                cell,
                                &foreign_settled,
                                &mut errors,
                                drop,
                            );
                        }
                    }
                }
                let (mut flushed, retained_errors) = self.resume_budget_flushes(shutdown).await;
                errors.extend(retained_errors);

                // Include accrual that arrived while retained operations were awaiting their
                // receipts. Capture is entirely in memory; each immutable flight owns its debt
                // before any Store call can suspend this future.
                let mask2 = mask1 | self.budget.take_flags();
                // A cell still dirty (a capture refused while its flight is in flight, a
                // retained correction, leftover deltas or rolled windows) is walked again on
                // the next tick, not at the backstop: its shard is reflagged while its lock is
                // held.
                let new_flights = crate::off_path::governance::state::state_flush_walk(
                    self.budget.write_masked(mask2),
                    |id: &Text,
                     cell: &mut BudgetCell,
                     flights: &mut Vec<Arc<BudgetFlushFlight>>| {
                        #[cfg(test)]
                        self.budget
                            .flush_cells_visited
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if !cell.dirty {
                            return false;
                        }
                        if self.budget_bucket_deleting(id) {
                            return true;
                        }
                        self.capture_budget_flushes(
                            id,
                            cell,
                            &foreign_settled,
                            &mut errors,
                            |flight| {
                                flights.push(flight);
                            },
                        );
                        cell.mutate(|cell| {
                            cell.dirty = cell.correction.is_some()
                                || !ExactUsageDelta::of(cell, false).is_zero()
                                || !ExactUsageDelta::of(cell, true).is_zero()
                                || !cell.rolled.is_empty()
                                || !cell.rolled_eras.is_empty();
                        });
                        cell.dirty
                    },
                    |index| self.budget.reflag(index),
                );
                #[cfg(test)]
                self.assert_dirty_cells_flagged();
                let (late_flushed, late_errors) = if shutdown {
                    self.resume_budget_flushes(true).await
                } else {
                    self.resume_budget_flush_list(new_flights, false).await
                };
                flushed += late_flushed;
                errors.extend(late_errors);
                if !errors.is_empty() {
                    let failed = errors.len();
                    if shutdown {
                        diag_error!(
                            BUDGET_FLUSH_PARTIAL_FAILURE,
                            failed,
                            flushed,
                            "shutdown budget flush retains unresolved raw custody: {}",
                            Joined(&errors)
                        );
                    } else {
                        diag_warn!(
                            BUDGET_FLUSH_PARTIAL_FAILURE,
                            failed,
                            flushed,
                            "budget flush retains exact operations for retry: {}",
                            Joined(&errors)
                        );
                    }
                }
                flushed
            })
            .await
    }

    pub fn lookup_credential(
        &self,
        kind: &str,
        public_id: &str,
    ) -> Option<(Arc<VirtualKey>, CredentialSecret)> {
        thread_local! {
            /// The credential index's lookup key, refilled per lookup on this thread: the index
            /// is keyed by owned pairs, and the probe reuses its buffers instead of copying both.
            static PROBE: std::cell::RefCell<(String, String)> =
                const { std::cell::RefCell::new((String::new(), String::new())) };
        }
        PROBE.with(|probe| {
            let mut probe = probe.borrow_mut();
            probe.0.clear();
            probe.0.push_str(kind);
            probe.1.clear();
            probe.1.push_str(public_id);
            self.caches_read().by_credential.get(&*probe).cloned()
        })
    }

    pub fn credential_secret(
        &self,
        kind: &str,
        public_id: &str,
        now: u64,
    ) -> (busbar_contract::redacted::Secret<String>, bool) {
        let keys = self.at_rest_keys();

        let (key, plain, enabled) = match self.lookup_credential(kind, public_id) {
            Some((key, cred)) => {
                let plain = if cred.meta.is_live(now) {
                    // Hand the opened plaintext over without copying it, to the `Secret` that
                    // wipes it.
                    super::at_rest::open(keys.as_deref(), &cred.meta, &cred.secret)
                        .map(busbar_contract::secure::SecureString::into_string)
                } else {
                    None
                };
                (
                    key.id.clone(),
                    plain,
                    key.enabled && !key_row_expired(&key, now),
                )
            }
            None => (String::new(), None, false),
        };
        let revoked = self.is_revoked_at(&key, now);
        let live = enabled && plain.is_some() && !revoked;
        let secret = plain.unwrap_or_default();
        (busbar_contract::redacted::Secret::new(secret), live)
    }
}

/// Every budget shard, as a flush mask.
const ALL_SHARDS: u64 = u64::MAX >> (64 - GOV_SHARDS);

/// The metering row's `(lane, provider)` columns for one unit on `lane` (split as `plane`,
/// `subject`), served by `provider`. An unqualified lane is its own lane column, with its upstream
/// provider. A plane lane served by a named provider keeps the whole lane as its lane column and
/// the serving provider as its provider, so the row holds the member AND the provider that served
/// it (the per-member usage read totals spend by provider from it); the readers take a lane column
/// that holds the plane separator as the qualified lane itself (`metering_lane`, `on_lane`). A
/// plane lane no provider served is filed `(subject, plane)`: the plane key in the provider column
/// names its lane.
pub(super) fn metering_columns<'a>(
    lane: &'a str,
    plane: &'a str,
    subject: &'a str,
    provider: Option<&'a str>,
) -> (&'a str, &'a str) {
    match provider {
        _ if plane.is_empty() => (lane, provider.unwrap_or("")),
        Some(served) if !served.is_empty() => (lane, served),
        _ => (subject, plane),
    }
}

/// The backstop found a dirty cell in a shard whose flag was clear: every mutable shard access
/// sets the flag, so this is a bug. It is flushed by the same walk; tests fail, release audits once.
fn report_unflagged_dirty_cell(bucket: &str) {
    static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if cfg!(debug_assertions) {
        panic!("budget cell {bucket} was dirty in a shard whose flag was clear");
    }
    if !REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!(
            audit = "budget_dirty_unflagged",
            bucket,
            "budget flush backstop found a dirty cell in an unflagged shard; flushed it"
        );
    }
}

impl GovState {
    /// Test invariant at the end of every flush: a dirty cell always sits in a flagged shard.
    #[cfg(test)]
    pub(super) fn assert_dirty_cells_flagged(&self) {
        for index in 0..GOV_SHARDS {
            let map = self.budget.shard_at(index).read();
            if map.values().any(|cell| cell.dirty) {
                assert!(
                    self.budget.flagged_at(index),
                    "shard {index} holds a dirty budget cell but its flag is clear"
                );
            }
        }
    }
}

/// The refusal naming the bucket that blocked, in its window: the cost scheme's shared names for
/// its group, scope and downgrade member set. The key's own bucket has no group; it is named by
/// the key's id, the one name here the cost scheme does not hold. `of` names the unit of a budget
/// of a unit (`None` for money and every other metric).
fn bucket_refusal(
    bucket: &crate::cost::ChainBucket<'_>,
    metric: &'static str,
    of: Option<&'static str>,
    downgrade_to: Option<&Text>,
    retry_after: Option<u64>,
) -> LimitBlocked {
    LimitBlocked::Limit {
        group: match bucket.group_text {
            Some(group) => group.clone(),
            None => crate::cold::governance::state::state_key_bucket_name(bucket.bucket_id),
        },
        metric,
        window: Some(bucket.window),
        scope: bucket.scope_text.cloned(),
        downgrade_to: downgrade_to.cloned(),
        retry_after,
        of,
    }
}

/// What refuses one more unit of work on a bucket ([`bucket_blocked`]): the metric word, the
/// unit when it is a budget of a unit, and whether the money spend could not be derived.
#[derive(Debug, Clone, Copy)]
struct Block {
    metric: &'static str,
    of: Option<&'static str>,
    refused: bool,
}

impl Block {
    /// The scope a refusal on this block sends traffic to instead, when the governing budget
    /// declared `on_exhaust: downgrade`: the money budget's, or the named unit budget's. Only a
    /// budget block downgrades, and never one whose spend could not be derived.
    fn downgrade<'b>(&self, bucket: &crate::cost::ChainBucket<'b>) -> Option<&'b Text> {
        if self.metric != "budget" || self.refused {
            return None;
        }
        match self.of {
            None => bucket.downgrade_text,
            Some(unit) => bucket
                .unit_budgets
                .iter()
                .find(|budget| budget.unit == unit)
                .and_then(|budget| budget.downgrade_text.as_ref()),
        }
    }
}

/// The block a fleet shortfall on `bucket` names ([`super::fleet_cap::Short`]). The fleet record
/// holds one entry per unit, at the smaller of the unit's named caps and its budget, and is short
/// under the unit's name; that shortfall is the unit's BUDGET (metric `budget`, `of` the unit, its
/// downgrade) when the budget's cap is the one that binds: the bucket names no cap of the unit, or
/// only larger ones. At an equal named cap the named cap refuses, as [`bucket_blocked`] judges
/// named caps before budgets. Every other metric (requests, money, a plain count cap) is itself.
fn fleet_block(bucket: &crate::cost::ChainBucket<'_>, metric: &'static str) -> Block {
    let budget = bucket
        .unit_budgets
        .iter()
        .find(|budget| budget.unit == metric)
        .filter(|budget| {
            bucket
                .unit_caps
                .iter()
                .all(|&(name, cap)| name != metric || budget.cap < cap)
        });
    match budget {
        Some(budget) => Block {
            metric: "budget",
            of: Some(budget.unit),
            refused: false,
        },
        None => Block {
            metric,
            of: None,
            refused: false,
        },
    }
}

/// A unit's settled count on a bucket's live cell (`None`: no cell of the window), the larger of
/// its own and its pending correction branch's.
fn unit_used(live: Option<&BudgetCell>, name: &str) -> Count {
    live.map_or(Count::ZERO, |cell| {
        cell.correction.as_ref().map_or_else(
            || cell.unit_total(name),
            |branch| cell.unit_total(name).max(branch.accepted.unit_total(name)),
        )
    })
}

/// The first of the bucket's budgets of a unit that is dry on its live cell: the unit's settled
/// count has reached the cap. A unit of work with no estimate is SETTLE-ONLY (design c3): counts
/// land after the call, so the unit of work that crosses the cap completes and the next is
/// refused. A unit of work that states an estimate is judged again after every check passed, by
/// its reservation ([`unit_legs`], `UnitWindows::reserve`): settled + reserved + its estimate.
fn dry_unit_budget(
    bucket: &crate::cost::ChainBucket<'_>,
    live: Option<&BudgetCell>,
) -> Option<&'static str> {
    bucket
        .unit_budgets
        .iter()
        .find(|budget| unit_used(live, budget.unit) >= whole_count(budget.cap))
        .map(|budget| budget.unit)
}

/// The legs one unit of work asks to hold: a chain's budgets of a unit are few, so they stay inline.
type LegScratch = smallvec::SmallVec<[super::unit_window::Leg; 4]>;

/// For each leg, in the same order: the index of its bucket in the admission's buckets and its
/// unit, so a refused leg names the bucket and the unit that refused.
type LegNames = smallvec::SmallVec<[(usize, &'static str); 4]>;

/// One leg per budget of a unit on `bucket` whose estimate, `units::total_of` over the unit of
/// work's `estimates` on `lane`, is positive: the cell is (the bucket's stored name, the start of
/// the window `cell` counts, the unit's name), the cap is the budget's, and the settled count is
/// the cell's, read as admission's own rule reads it ([`unit_used`]). The caller holds the guard
/// of `bucket`'s shard, and `cell` was read under it. `at` is `bucket`'s index, kept in `names`.
/// `Err(unit)`: the estimate of `unit` leaves the count range, so it can never fit: the admission
/// is refused on that budget.
fn unit_legs(
    bucket: &crate::cost::ChainBucket<'_>,
    at: usize,
    cell: Option<&BudgetCell>,
    window: u64,
    lane: &str,
    estimates: &[(&str, Count)],
    legs: &mut LegScratch,
    names: &mut LegNames,
) -> Result<(), &'static str> {
    // A budget of a unit is a group bucket's, and a group bucket always carries its stored name.
    let Some(name) = bucket.bucket_text else {
        return Ok(());
    };
    // The cell of the bucket's window, if any: an older window's cell counts nothing, and a
    // newer one (a later clock already rolled it) is the window the charge below reaches.
    let live = cell.filter(|cell| cell.window_start >= window);
    let window = live.map_or(window, |cell| cell.window_start);
    for budget in bucket.unit_budgets {
        let estimate = super::units::total_of(budget.unit, lane, estimates.iter().copied())
            .map_err(|_| budget.unit)?;
        if estimate <= Count::ZERO {
            continue;
        }
        legs.push(super::unit_window::Leg {
            cell: super::unit_window::CellKey {
                bucket: shared_name(name),
                window,
                unit: Arc::clone(&budget.unit_text),
            },
            cap: whole_count(budget.cap),
            settled: unit_used(live, budget.unit),
            estimate,
        });
        names.push((at, budget.unit));
    }
    Ok(())
}

/// The bucket's stored name as a shared handle: the resolved rates made it shared once, so this
/// lends it again. A fixed word (never a resolved bucket's) is made shared out of line.
fn shared_name(name: &Text) -> Arc<str> {
    match name {
        Text::Shared(shared) => Arc::clone(shared),
        Text::Fixed(word) => crate::cold::governance::state::state_shared_name(word),
    }
}

/// The refusal of a unit of work whose estimate of `unit` does not fit the bucket's budget of it:
/// exactly the refusal of that budget dry on its settled count (metric `budget`, the unit named,
/// the budget's downgrade, the wait to the window's end).
fn unit_budget_refusal(
    bucket: &crate::cost::ChainBucket<'_>,
    unit: &'static str,
    now: u64,
) -> LimitBlocked {
    let block = Block {
        metric: "budget",
        of: Some(unit),
        refused: false,
    };
    bucket_refusal(
        bucket,
        block.metric,
        block.of,
        block.downgrade(bucket),
        super::window_end(bucket.window, now).map(|end| end.saturating_sub(now).max(1)),
    )
}

/// Admission's rule for one bucket: what refuses one more request on it (`cell` is the bucket's
/// cell, read in `window`; a cell of an older window counts nothing), and whether its spend could
/// not be derived (`true` refuses on budget and never downgrades). Read under the write guards by
/// [`GovState::admit_checked`] and under a read guard by [`GovState::budget_downgrade`], so both
/// judge a bucket alike. `money` false (a counted unit, whose route charges no money unit) judges
/// no money budget: its spend is not derived and its cap refuses nothing. A budget of a unit is a
/// count, not money, so it is judged either way.
fn bucket_blocked(
    bucket: &crate::cost::ChainBucket<'_>,
    cell: Option<&BudgetCell>,
    window: u64,
    cost: &crate::cost::CostBasis,
    fee: i64,
    money: bool,
) -> Option<Block> {
    // The cell of the bucket's window, if any: an older window's cell counts nothing.
    let live = cell.filter(|cell| cell.window_start >= window);
    let (requests, derived) = match live {
        Some(cell) => (
            cell.correction.as_ref().map_or(cell.requests, |branch| {
                cell.requests.max(branch.accepted.requests)
            }),
            bucket.budget_cap.filter(|_| money).map_or(Ok(0), |_| {
                let before = cell.spend(cost, true).and_then(Money::minor_i64)?;
                match &cell.correction {
                    Some(branch) => branch
                        .accepted
                        .spend(cost, true)
                        .and_then(Money::minor_i64)
                        .map(|after| before.max(after)),
                    None => Ok(before),
                }
            }),
        ),

        None => (0, Ok(0)),
    };

    let (derived, refused) = match derived {
        Ok(d) => (d, false),
        Err(_) => (0, true),
    };

    // Requests, then each named cap in the bucket's order, then each budget of a unit, then the
    // money budget: the first that refuses names the refusal.
    let capped = || {
        bucket
            .unit_caps
            .iter()
            .find(|&&(name, cap)| unit_used(live, name) >= whole_count(cap))
            .map(|&(name, _)| name)
    };
    let (metric, of, refused) = if bucket
        .requests_cap
        .is_some_and(|cap| requests.saturating_add(1) > cap)
    {
        ("requests", None, refused)
    } else if let Some(name) = capped() {
        (name, None, refused)
    } else if let Some(unit) = dry_unit_budget(bucket, live) {
        // A count is never underived: this block always downgrades when its budget says so.
        ("budget", Some(unit), false)
    } else if money
        && bucket
            .budget_cap
            .is_some_and(|cap| refused || derived >= cap || derived.saturating_add(fee) > cap)
    {
        ("budget", None, refused)
    } else {
        return None;
    };
    Some(Block {
        metric,
        of,
        refused,
    })
}

fn refund_in_place(cell: &mut BudgetCell, lane: Option<(&str, &str)>, era: BudgetEra) {
    cell.mutate(|cell| {
        match lane {
            None => {
                cell.billable_requests = cell.billable_requests.saturating_sub(1);
                cell.fee_eras.refund(era);
            }

            Some((lane, unit)) => {
                let charged =
                    (cell.lanes.iter_mut()).find(|m| &*m.lane == lane && m.cohort() == era);
                if let Some(m) = charged {
                    take_one(&mut m.cur, unit);
                }
            }
        }
        cell.dirty = true;
    });
}

fn take_one(counts: &mut BTreeMap<String, Count>, unit: &str) {
    if let Some(n) = counts.get_mut(unit) {
        if *n < Count::ONE {
            return;
        }
        *n = n
            .checked_sub(Count::ONE)
            .expect("fee refund count overflow");
        if n.is_zero() {
            counts.remove(unit);
        }
    }
}

pub(crate) fn money_refusal(
    bucket_id: &str,
    e: &busbar_kernel_ledger::cost::MoneyError,
) -> RecordStoreError {
    rendered_error(
        RecordStoreError::from,
        format_args!("the spend of bucket `{bucket_id}` cannot be priced: {e}"),
    )
}

/// A bucket's cell rebuilt from its durable rows (hydration, recovery, corrections and usage
/// views); the rebuild itself is off-path code.
pub(crate) fn durable_cell(
    bucket_id: &str,
    row: busbar_contract::records::UsageLedger,
    eras: busbar_contract::records::UsageLedger,
    window: u64,
) -> RecordStoreResult<BudgetCell> {
    crate::off_path::governance::state::state_durable_cell(bucket_id, row, eras, window)
}

#[path = "money_view.rs"]
pub(crate) mod money_view;

/// Whether `key`'s stored `expires_at` has passed as of `now` (owner-signed 2026-10-30, SEC-VKEY):
/// `expires_at == now` is already expired, as a token's `exp == now` is.
pub(crate) fn key_row_expired(key: &VirtualKey, now: u64) -> bool {
    key.expires_at.is_some_and(|exp| exp <= now)
}

/// Per-admission scratch sized to the key's chain depth; inline (no heap) for ordinary chains.
type ChainScratch<T> = smallvec::SmallVec<[T; 8]>;

/// One bucket a served unit's counts accrue to, borrowed from the key's chain (no copies).
struct ChainTarget<'a> {
    bucket: &'a str,
    window: u64,
    group: Option<&'a str>,
}

impl super::unit_checkpoint_counts::CountTarget for ChainTarget<'_> {
    fn bucket(&self) -> &str {
        self.bucket
    }
    fn window(&self) -> u64 {
        self.window
    }
    fn group(&self) -> Option<&str> {
        self.group
    }
}

/// Flush failure messages rendered `a, b, c` straight into the log line.
struct Joined<'a>(&'a [String]);

impl std::fmt::Display for Joined<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Joined(errors) = *self;
        for (i, error) in errors.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(error)?;
        }
        Ok(())
    }
}

/// The at-rest keys of a config's signing keys: the signing key's, and, while a rotation is in
/// progress, the previous key's (the first of `auth.signing_keys_verify_only`), under which rows
/// sealed before the rotation still open until the re-wrap pass re-seals them (Designer 2A 15:08).
fn at_rest_keys_of(keys: &SigningKeys) -> super::at_rest::AtRestKeys {
    let previous = keys.verify_only.first();
    super::at_rest::AtRestKeys::new(
        keys.signer.secret_bytes(),
        previous.map(|previous| &previous[..]),
    )
}

/// The audit cursor keys of a config's signing keys, exactly: the signing key (it mints) and the
/// verify-only keys; `None` drops them all.
fn install_cursor_keys(keys: Option<&SigningKeys>) {
    let Some(keys) = keys else {
        crate::audit::cursor::install_keys(&[]);
        return;
    };
    let signer = keys.signer.secret_bytes();
    let mut materials: Vec<&[u8]> = vec![&signer[..]];
    materials.extend(keys.verify_only.iter().map(|key| &key[..]));
    crate::audit::cursor::install_keys(&materials);
}

/// Test seam: one step run on this thread between admission's read of the unresolved-target marks
/// and its first shard guard, so a test lands a concurrent step exactly there.
#[cfg(test)]
pub(crate) mod admit_pause {
    use std::cell::RefCell;

    thread_local! {
        static STEP: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Runs `step` once, the next time an admission on this thread reaches the pause point.
    pub(crate) fn once(step: impl FnOnce() + 'static) {
        STEP.with(|slot| *slot.borrow_mut() = Some(Box::new(step)));
    }

    pub(super) fn reached() {
        if let Some(step) = STEP.with(|slot| slot.borrow_mut().take()) {
            step();
        }
    }
}

#[cfg(test)]
mod historical_fee_tests {
    use super::*;

    #[tokio::test]
    async fn an_explicit_fee_refund_uses_only_the_original_minute() {
        let gov = GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap();
        let mut cell = BudgetCell::fresh(60);
        let counts = std::collections::BTreeMap::from([("fee".to_owned(), Count::ONE)]);
        let era = BudgetEra::at(RawRateEra::legacy(1), 70);
        cell.accrue_cohort("lane", era, &counts).unwrap();
        cell.roll(120);
        cell.accrue_cohort("lane", era, &counts).unwrap();
        super::super::sharded::put(&mut gov.budget.write("bucket"), "bucket", cell);
        for _ in 0..2 {
            gov.refund_bucket(
                "bucket",
                super::super::WINDOW_MINUTE,
                70,
                ("lane", "fee"),
                Some(era.raw),
            );
        }
        let map = gov.budget.read("bucket");
        let cell = &map["bucket"];
        assert!(cell.rolled.is_empty() && cell.rolled_eras.is_empty());
        assert_eq!(cell.lanes[0].cur["fee"], Count::ONE);
    }
}
