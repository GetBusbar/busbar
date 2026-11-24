// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host custody for cross-request accounting. Plugins never construct a charging binding.
use super::*;
use crate::persistence::observations::{
    Binding, BoundScope, BudgetBinding, ObservationStore, PrincipalBinding, RatedSubject, Receipt,
};
use busbar_contract::kept::Text;
use busbar_contract::observation::{Observation, ScopeId};
use busbar_kernel_ledger::cost::{ClassPrice, NANOS_PER_CENT};

/// Operator-approved accounting policy for one configured upstream binding.
/// The root supplies this only after routing has verified the selected destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservationPolicy {
    /// The four names are shared text, made once when the root builds the policy: a scope's
    /// binding shares them and copies none.
    pub instance: Text,
    pub destination: Text,
    pub serving_subject: Text,
    pub accounting_namespace: Text,
    /// Eligible declared classes, excluding gateway admission/fee counts.
    pub classes: Vec<u32>,
    /// Additional approved accounting lanes. Index zero always remains the serving lane.
    pub rated_subjects: Vec<Text>,
    /// Conservative liability retained until an explicitly closed final scope.
    pub reserve_nanos: u128,
    pub ordered_revisions: bool,
}

#[derive(Debug)]
pub enum ObservationRuntimeError {
    Unauthorized,
    Unpriced,
    AlreadyBound,
    LegacyOverlap,
    /// Creation committed; its retained scope still needs local attachment.
    RecoveringScope,
    Store(crate::persistence::observations::Error),
}
impl From<crate::persistence::observations::Error> for ObservationRuntimeError {
    fn from(error: crate::persistence::observations::Error) -> Self {
        Self::Store(error)
    }
}

/// A failed backend read can be retried against the committed ID. A definitive
/// binding, ownership or data error must still reach the caller.
fn attachment_error(error: crate::persistence::observations::Error) -> ObservationRuntimeError {
    use crate::persistence::observations::Error;
    use busbar_contract::persistence::Failure;
    match error {
        Error::Backend(
            Failure::Refused | Failure::Overloaded | Failure::Unknown | Failure::Unavailable,
        ) => ObservationRuntimeError::RecoveringScope,
        other => ObservationRuntimeError::Store(other),
    }
}

/// Stable, collision-free identity for a dated enforcement cell.
pub(crate) fn budget_id(bucket: &str, window: u64) -> String {
    // JSON array framing distinguishes arbitrary bucket strings and window boundaries.
    busbar_contract::json::to_string(&(bucket, window)).expect("strings and integers serialize")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingKind {
    Create,
    Submit,
    Close,
}
#[derive(Clone, Copy)]
pub(super) struct PendingObservation {
    kind: PendingKind,
    operation: crate::persistence::facade::PendingId,
    scope: ScopeId,
}

fn attempt_owned(open: &Open, class: &str) -> Result<bool, ObservationRuntimeError> {
    let Some(native) = &open.native else {
        return Ok(false);
    };
    let parts = native
        .checkpoint()
        .partitions
        .as_ref()
        .ok_or(ObservationRuntimeError::Unauthorized)?;
    Ok(parts.attempt_classes.contains(class))
}

impl PlaneMoney {
    fn observation_lock(
        &self,
        unit: UnitKey,
    ) -> Result<Arc<tokio::sync::Mutex<()>>, ObservationRuntimeError> {
        self.shard(unit)
            .get_mut(&unit)
            .map(|open| {
                open.observation_lock
                    .get_or_insert_with(Default::default)
                    .clone()
            })
            .ok_or(ObservationRuntimeError::Unauthorized)
    }

    fn release_observation_create(&self, unit: UnitKey) {
        if let Some(open) = self.shard(unit).get_mut(&unit) {
            open.observation_started = false;
            open.observation_classes.clear();
        }
    }

    fn observation_error(
        &self,
        unit: UnitKey,
        kind: PendingKind,
        error: crate::persistence::observations::Error,
    ) -> ObservationRuntimeError {
        if let crate::persistence::observations::Error::Pending { operation, scope } = &error {
            if let Some(open) = self.shard(unit).get_mut(&unit) {
                open.observation_pending = Some(PendingObservation {
                    kind,
                    operation: *operation,
                    scope: *scope,
                });
            }
        } else if kind == PendingKind::Create {
            self.release_observation_create(unit);
        }
        ObservationRuntimeError::Store(error)
    }
    async fn resume_observation(
        &self,
        unit: UnitKey,
        kind: PendingKind,
    ) -> Result<Option<ScopeId>, ObservationRuntimeError> {
        let pending = self
            .shard(unit)
            .get(&unit)
            .and_then(|open| open.observation_pending);
        let Some(pending) = pending else {
            return Ok(None);
        };
        if pending.kind != kind {
            return Err(ObservationRuntimeError::AlreadyBound);
        }
        use crate::persistence::observations::Error;
        let result = match self
            .observation_store()?
            .retry(pending.operation, pending.scope)
            .await
        {
            Ok(applied) => applied,
            // A facade lookup failure did not establish whether the original mutation applied.
            Err(Error::Store(_) | Error::Pending { .. }) => {
                return Err(ObservationRuntimeError::Store(Error::Pending {
                    operation: pending.operation,
                    scope: pending.scope,
                }));
            }
            // The facade retires a NoEffect or a definitive decision. Its exact ID cannot be
            // retried; release the local claim when the original create did not apply.
            Err(error) => {
                if let Some(open) = self.shard(unit).get_mut(&unit) {
                    open.observation_pending = None;
                }
                return Err(self.observation_error(unit, kind, error));
            }
        };
        if let Some(open) = self.shard(unit).get_mut(&unit) {
            open.observation_pending = None;
            if result && kind == PendingKind::Create {
                open.observation_created = Some(pending.scope);
            }
        }
        if result {
            Ok(Some(pending.scope))
        } else {
            if kind == PendingKind::Create {
                self.release_observation_create(unit);
            }
            Err(ObservationRuntimeError::Unpriced)
        }
    }
    async fn refresh_observation_views(&self, unit: UnitKey) {
        let Some(binding) = self
            .shard(unit)
            .get(&unit)
            .and_then(|o| o.observation_binding.clone())
        else {
            return;
        };
        let Ok(store) = self.observation_store() else {
            return;
        };
        for budget in &binding.budgets {
            let Ok((id, window)) = busbar_contract::json::parse_str::<(String, u64)>(&budget.id)
            else {
                continue;
            };
            let _claim = self
                .gov
                .observation_claims
                .claim_async(budget.id.clone())
                .await;
            let total = store.budget(&budget.id).await.unwrap_or_else(|_| {
                crate::persistence::observations::BudgetTotal {
                    spent_nanos: u128::MAX,
                    ..Default::default()
                }
            });
            self.gov.cache_observation_total(&id, window, total);
        }
    }

    fn observation_store(&self) -> Result<ObservationStore, ObservationRuntimeError> {
        let store = self
            .gov
            .core_store_handle()
            .map_err(|_| ObservationRuntimeError::Unauthorized)?;
        Ok(ObservationStore::open(store)?)
    }

    fn observation_identity(
        &self,
        unit: UnitKey,
        policy: &ObservationPolicy,
    ) -> Result<(Arc<UnitMoney>, PrincipalBinding), ObservationRuntimeError> {
        let all = self.shard(unit);
        let open = all
            .get(&unit)
            .ok_or(ObservationRuntimeError::Unauthorized)?;
        if open.finished
            || open.ledgered
            || open.abandoned
            || open.grant.is_none()
            || policy.instance.is_empty()
            || policy.destination.is_empty()
            || policy.accounting_namespace.is_empty()
        {
            return Err(ObservationRuntimeError::Unauthorized);
        }
        // Ownership is frozen before effects become available. Refuse before create/resume/
        // attach can acquire an observation liability, even when no usage has been reported.
        for &class in &policy.classes {
            let name = open
                .money
                .classes
                .get(class as usize)
                .ok_or(ObservationRuntimeError::Unpriced)?;
            if attempt_owned(open, name)? {
                return Err(ObservationRuntimeError::LegacyOverlap);
            }
        }
        let money = open.money.clone();
        let identity = PrincipalBinding {
            // The key's id is a plain string on the key: made shared once here, then shared by
            // the binding built from this identity.
            principal: Text::from(Arc::<str>::from(money.key.id.as_str())),
            instance: policy.instance.clone(),
            destination: policy.destination.clone(),
            accounting_namespace: policy.accounting_namespace.clone(),
        };
        Ok((money, identity))
    }

    /// Freeze the admitted caller, budget chain, declared classes and original tariff.
    /// This entry point is host-only; the wire accepts neither policy nor prices.
    pub async fn issue_observation_scope(
        &self,
        unit: UnitKey,
        policy: &ObservationPolicy,
    ) -> Result<ScopeId, ObservationRuntimeError> {
        let _operation = self.observation_lock(unit)?.lock_owned().await;
        let (money, principal) = self.observation_identity(unit, policy)?;
        if let Some(scope) = self.observation_scope(unit) {
            return Ok(scope);
        }
        let resumed = self.resume_observation(unit, PendingKind::Create).await?;
        let created = self
            .shard(unit)
            .get(&unit)
            .and_then(|open| open.observation_created);
        if let Some(scope) = resumed.or(created) {
            let store = self.observation_store()?;
            let bound = store
                .bind_scope(scope, principal)
                .await
                .map_err(attachment_error)?;
            let binding = store.binding(&bound).await.map_err(attachment_error)?;
            self.install_observation_scope(unit, bound, &binding)?;
            self.refresh_observation_views(unit).await;
            return Ok(scope);
        }
        if policy.reserve_nanos == 0
            || policy.classes.is_empty()
            || policy.classes.len() > 64
            || policy.rated_subjects.len() > 15
        {
            return Err(ObservationRuntimeError::Unpriced);
        }
        {
            let all = self.shard(unit);
            if all.get(&unit).is_none_or(|o| o.observation.is_some()) {
                return Err(ObservationRuntimeError::AlreadyBound);
            }
        }
        let mut classes = BTreeMap::new();
        for &class in &policy.classes {
            let name = money
                .classes
                .get(class as usize)
                .ok_or(ObservationRuntimeError::Unpriced)?;
            if money.fee.is_fee(class) || classes.insert(class, name.clone()).is_some() {
                return Err(ObservationRuntimeError::Unpriced);
            }
        }
        let lanes = || std::iter::once(&policy.serving_subject).chain(policy.rated_subjects.iter());
        let subjects = lanes()
            .enumerate()
            .map(
                |(at, lane)| -> Result<RatedSubject, ObservationRuntimeError> {
                    if lanes().take(at).any(|earlier| earlier == lane) {
                        return Err(ObservationRuntimeError::Unpriced);
                    }
                    let pricing = money.cost.rate_card().lane_pricing(lane);
                    // An absent rate card cannot silently make an expensive leaf free.
                    if !pricing.rate_card.pricing_enabled() {
                        return Err(ObservationRuntimeError::Unpriced);
                    }
                    let mut rates_nanos = BTreeMap::new();
                    for (&class, name) in &classes {
                        let ClassPrice::Nanos(rate) = pricing.class_price(name) else {
                            return Err(ObservationRuntimeError::Unpriced);
                        };
                        rates_nanos.insert(class, rate);
                    }
                    Ok(RatedSubject {
                        name: lane.clone(),
                        rates_nanos,
                    })
                },
            )
            .collect::<Result<Vec<_>, _>>()?;
        let (plane, set) = busbar_kernel_ledger::cost::split_plane_lane(&money.member_set);
        let chain = money
            .cost
            .chain_for(&money.key)
            .map_err(|_| ObservationRuntimeError::Unpriced)?;
        let ordinary = self
            .gov
            .ordinary_budget_state(&money.cost, &money.key, money.arrived);
        let budgets = chain
            .iter()
            .filter(|b| b.applies_to(plane, set))
            .map(|bucket| -> Result<BudgetBinding, ObservationRuntimeError> {
                let window = crate::governance::budget_window(bucket.window, money.arrived);
                let spent = ordinary
                    .iter()
                    .find(|b| b.bucket_id == bucket.bucket_id)
                    .ok_or(ObservationRuntimeError::Unpriced)?
                    .spend_micros_at_current_rate;
                let limit = match bucket.budget_cap {
                    Some(cap) => u128::try_from(cap)
                        .map_err(|_| ObservationRuntimeError::Unpriced)?
                        .checked_mul(NANOS_PER_CENT)
                        .ok_or(ObservationRuntimeError::Unpriced)?
                        .saturating_sub(
                            u128::try_from(spent)
                                .map_err(|_| ObservationRuntimeError::Unpriced)?
                                .saturating_mul(NANOS_PER_MICRO),
                        ),
                    None => u128::MAX,
                };
                Ok(BudgetBinding {
                    id: budget_id(bucket.bucket_id, window),
                    limit_nanos: limit,
                    reserve_nanos: policy.reserve_nanos,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let binding = Binding {
            principal: principal.principal.clone(),
            group: money.key.group.clone().unwrap_or_default(),
            instance: principal.instance.clone(),
            destination: principal.destination.clone(),
            accounting_namespace: principal.accounting_namespace.clone(),
            serving_subject: policy.serving_subject.clone(),
            rate_time: money.arrived,
            subjects,
            budgets,
            ordered_revisions: policy.ordered_revisions,
            classes,
        };
        let store = self.observation_store()?;
        {
            let mut all = self.shard(unit);
            let open = all
                .get_mut(&unit)
                .ok_or(ObservationRuntimeError::Unauthorized)?;
            if open.observation_started {
                return Err(ObservationRuntimeError::AlreadyBound);
            }
            if open.last.iter().any(|u| {
                units_bill(u.source) && u.amount != 0 && binding.classes.contains_key(&u.class)
            }) {
                return Err(ObservationRuntimeError::LegacyOverlap);
            }
            // Claim before the first await: uncertain reservation creation must never trigger
            // a second scope (or a second paid operation) on a repeated plugin poll.
            open.observation_started = true;
            open.observation_classes.extend(binding.classes.keys());
        }
        let scope = store
            .create_scope(binding)
            .await
            .map_err(|e| self.observation_error(unit, PendingKind::Create, e))?;
        if let Some(open) = self.shard(unit).get_mut(&unit) {
            open.observation_created = Some(scope);
        }
        let bound = store
            .bind_scope(scope, principal)
            .await
            .map_err(attachment_error)?;
        let binding = store.binding(&bound).await.map_err(attachment_error)?;
        self.install_observation_scope(unit, bound, &binding)?;
        self.refresh_observation_views(unit).await;
        Ok(scope)
    }

    /// Reattach only through a newly admitted host identity. Unknown IDs stay unattributed.
    /// The original tariff, date and subjects are read from durable custody, never refreshed.
    pub async fn attach_observation_scope(
        &self,
        unit: UnitKey,
        policy: &ObservationPolicy,
        scope: ScopeId,
    ) -> Result<(), ObservationRuntimeError> {
        let _operation = self.observation_lock(unit)?.lock_owned().await;
        let (_, principal) = self.observation_identity(unit, policy)?;
        if self
            .shard(unit)
            .get(&unit)
            .is_none_or(|open| open.observation_started)
        {
            return Err(ObservationRuntimeError::AlreadyBound);
        }
        let store = self.observation_store()?;
        let bound = store.bind_scope(scope, principal).await?;
        let binding = store.binding(&bound).await?;
        self.install_observation_scope(unit, bound, &binding)?;
        self.refresh_observation_views(unit).await;
        Ok(())
    }

    fn install_observation_scope(
        &self,
        unit: UnitKey,
        bound: BoundScope,
        binding: &Binding,
    ) -> Result<(), ObservationRuntimeError> {
        let mut all = self.shard(unit);
        let open = all
            .get_mut(&unit)
            .ok_or(ObservationRuntimeError::Unauthorized)?;
        if open.observation.is_some() {
            return Err(ObservationRuntimeError::AlreadyBound);
        }
        for (&class, name) in &binding.classes {
            if open.money.classes.get(class as usize) != Some(name) || open.money.fee.is_fee(class)
            {
                return Err(ObservationRuntimeError::Unpriced);
            }
            // Stored scope classes, not an attach caller's policy list, decide what is bound.
            if attempt_owned(open, name)? {
                return Err(ObservationRuntimeError::LegacyOverlap);
            }
            if open
                .last
                .iter()
                .any(|u| u.class == class && units_bill(u.source) && u.amount != 0)
            {
                return Err(ObservationRuntimeError::LegacyOverlap);
            }
        }
        open.observation_classes.extend(binding.classes.keys());
        open.observation_binding = Some(Arc::new(binding.clone()));
        open.observation_created = None;
        open.observation = Some(Arc::new(bound));
        Ok(())
    }

    /// Check original durable pricing without disclosing prices or accepting guest authority.
    pub(crate) async fn require_observation_classes(
        &self,
        unit: UnitKey,
        required: &[u32],
    ) -> Result<(), ObservationRuntimeError> {
        if required.is_empty() {
            return Ok(());
        }
        let bound = self
            .shard(unit)
            .get(&unit)
            .and_then(|open| open.observation.clone())
            .ok_or(ObservationRuntimeError::Unauthorized)?;
        let binding = self.observation_store()?.binding(&bound).await?;
        if required.iter().any(|class| {
            !binding.classes.contains_key(class)
                || binding
                    .subjects
                    .iter()
                    .any(|subject| !subject.rates_nanos.contains_key(class))
        }) {
            return Err(ObservationRuntimeError::Unpriced);
        }
        Ok(())
    }

    pub fn observation_scope(&self, unit: UnitKey) -> Option<ScopeId> {
        self.shard(unit)
            .get(&unit)?
            .observation
            .as_ref()
            .map(|b| b.id())
    }

    pub fn observations_supported(&self) -> bool {
        self.observation_store().is_ok()
    }

    /// Acknowledge only the store's atomic event+journal+budget+dated-count commit.
    /// Cancellation drops transient attachment but never releases durable liability.
    pub async fn submit_observation(
        &self,
        unit: UnitKey,
        observation: &Observation<'_>,
        observed_at: u64,
    ) -> Result<Receipt, ObservationRuntimeError> {
        let _operation = self.observation_lock(unit)?.lock_owned().await;
        let bound = self
            .shard(unit)
            .get(&unit)
            .and_then(|o| o.observation.clone())
            .ok_or(ObservationRuntimeError::Unauthorized)?;
        self.resume_observation(unit, PendingKind::Submit).await?;
        let receipt = self
            .observation_store()?
            .submit(&bound, observation, observed_at)
            .await
            .map_err(|e| self.observation_error(unit, PendingKind::Submit, e))?;
        self.refresh_observation_views(unit).await;
        Ok(receipt)
    }

    /// The host invokes this only after it knows no new economic component can arrive.
    pub async fn close_observation_scope(
        &self,
        unit: UnitKey,
    ) -> Result<(), ObservationRuntimeError> {
        let _operation = self.observation_lock(unit)?.lock_owned().await;
        let bound = self
            .shard(unit)
            .get(&unit)
            .and_then(|o| o.observation.clone())
            .ok_or(ObservationRuntimeError::Unauthorized)?;
        if self
            .resume_observation(unit, PendingKind::Close)
            .await?
            .is_some()
        {
            self.refresh_observation_views(unit).await;
            return Ok(());
        }
        self.observation_store()?
            .close_scope(&bound)
            .await
            .map_err(|e| self.observation_error(unit, PendingKind::Close, e))?;
        self.refresh_observation_views(unit).await;
        Ok(())
    }
}
