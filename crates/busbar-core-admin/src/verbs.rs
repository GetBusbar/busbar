// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `Verbs` — the one entry point the admin codec calls: `execute(KernelVerb, &Grant<AdminVerb>)`, plus
//! the call context every verb needs (who is calling, what scope they were granted, the current
//! time, and the extra fields the verbs read).
//!
//! What happens before a verb's own effect, for EVERY verb, in this order:
//!
//! 1. **Scope.** `granted.allows(required_scope(verb))` — refused `Unauthorized` otherwise. Scope
//!    is resolved from [`crate::verb::LEGACY_VERBS`] for a legacy verb; the new verbs and the
//!    named surfaces are `Full`-scoped mutations and reads respectively by construction (a `Get*`
//!    surface is a read, everything else in that group is a mutation the calling context must
//!    already be authorized for by the time it reaches this crate — the admin plane's own auth
//!    middleware, which this crate does not run).
//! 2. **Rate limit.** The verb's class (a `ReadOnly` verb is `Forbidden`, anything else the class
//!    it declares, [`crate::verb::declared_class`], else `Crud`),
//!    then [`busbar_kernel::ratelimit::MutationLimiter::check`] — refused `RateLimited` otherwise. Reads never reach
//!    the limiter at all (their class is `Forbidden`, i.e. never checked). The limiter is the one
//!    the composition root built for the life of the node and handed to [`Verbs::new`], so the
//!    window outlives the request; and it spends only the new verbs (see [`Verbs::admit`] for why
//!    a legacy verb's budget is not spent here).
//! 3. **Nothing else.** There is no posture step: the admin API is dumb (#77(9) OWNER-LOCKED,
//!    `docs/design/BUSBAR-1.6.0.md` l.2279) — no verb carries dual control, escrow or operator
//!    signatures, and each verb is a plain scoped verb authorized by the token's grant. The five
//!    ledger views ([`crate::verb::LEDGER_VERBS`]) reach
//!    [`crate::governance::Governance::execute_ledger_read`], the three audit-chain reads
//!    ([`crate::verb::AUDIT_VERBS`]) reach [`crate::governance::Governance::execute_audit_read`],
//!    and every other new verb reaches [`crate::governance::Governance::execute_new_verb`], each
//!    having passed exactly the same scope and rate checks.
//! 4. **Idempotency** is not a step of this executor. The two replayable mutations, `POST /keys`
//!    and `POST /keys/{id}/rotate`, are answered by the served handlers in [`crate::keys`] behind
//!    the kernel's mutation limiter, against the node's one process-lifetime
//!    [`crate::idempotency::IdempotencyCache`]; [`Verbs::execute`] refuses both verbs.
//!
//! Only once all of that has admitted the call does anything reach [`crate::governance::Governance`]
//! or [`busbar_kernel::persistence::recovery_api::Store`]. That holds for the two disaster-recovery verbs too: their effect
//! lands on the store rather than on governance, but they are new verbs like any other, so they
//! reach the store only through [`Verbs::chain_break`] and [`Verbs::store_restore`], each of which
//! runs the same admission first. The bound store is
//! not handed out — a caller holding it could have run either with none of the checks,
//! and nothing in the type system would have asked it not to.

use crate::governance::{Governance, GovernanceError};
use crate::refusal::{store_error_into_refusal, ReasonCode, Refusal, RefusalStep};
use crate::verb::{KernelVerb, VerbScope, AUDIT_VERBS, LEDGER_VERBS, NEW_VERBS};
use busbar_contract::caps::{AdminVerb, Grant};
use busbar_kernel::persistence::recovery_api::Store;
use busbar_kernel::ratelimit::{MutationClass, MutationLimiter, RateCheck};
use std::sync::Arc;

pub fn required_scope(verb: KernelVerb) -> VerbScope {
    crate::verb::row_of(verb).map_or(VerbScope::Full, |row| row.scope)
}

fn class_of(verb: KernelVerb) -> MutationClass {
    if crate::verb::row_of(verb).is_some_and(|row| row.scope == VerbScope::ReadOnly) {
        MutationClass::Forbidden
    } else {
        crate::verb::declared_class(verb).unwrap_or(MutationClass::Crud)
    }
}

pub struct Verbs<G: Governance, S: Store + ?Sized> {
    governance: G,

    store: Option<Arc<S>>,

    limiter: Arc<MutationLimiter>,
}

impl<G: Governance, S: Store + ?Sized> Verbs<G, S> {
    pub fn new(governance: G, store: Option<Arc<S>>, limiter: Arc<MutationLimiter>) -> Self {
        Verbs {
            governance,
            store,
            limiter,
        }
    }

    fn admit(
        &self,
        verb: KernelVerb,
        actor: &str,
        granted: VerbScope,
        now: u64,
    ) -> Result<MutationClass, Refusal> {
        if !granted.allows(required_scope(verb)) {
            return Err(Refusal::new(RefusalStep::Admit, ReasonCode::Unauthorized));
        }
        let class = class_of(verb);
        if class == MutationClass::Forbidden || !NEW_VERBS.contains(&verb) {
            return Ok(class);
        }
        match self.limiter.check(actor, class, now) {
            RateCheck::Admitted => Ok(class),
            RateCheck::Denied { .. } => {
                Err(Refusal::new(RefusalStep::Admit, ReasonCode::RateLimited))
            }
        }
    }

    pub async fn execute(
        &self,
        verb: KernelVerb,
        admin: &Grant<AdminVerb>,
        actor: &str,
        granted: VerbScope,
        now: u64,
        request: &[u8],
    ) -> Result<G::Answer, Refusal> {
        if verb == KernelVerb::PostKeys || verb == KernelVerb::PostKeysIdRotate {
            return Err(Refusal::new(RefusalStep::Admit, ReasonCode::Internal));
        }
        self.admit(verb, actor, granted, now)?;

        if LEDGER_VERBS.contains(&verb) {
            return self
                .governance
                .execute_ledger_read(verb, admin, request)
                .await
                .map_err(GovernanceError::into_refusal);
        }

        if AUDIT_VERBS.contains(&verb) {
            return self
                .governance
                .execute_audit_read(verb, admin, request)
                .await
                .map_err(GovernanceError::into_refusal);
        }
        if NEW_VERBS.contains(&verb) {
            return self
                .governance
                .execute_new_verb(verb, admin, request)
                .await
                .map_err(GovernanceError::into_refusal);
        }
        self.governance
            .execute_legacy(verb, admin, request)
            .await
            .map_err(GovernanceError::into_refusal)
    }

    #[cfg(test)]
    fn store_for_test(&self) -> &S {
        self.store.as_deref().expect("these tests bind a store")
    }

    fn bound_store(&self) -> Result<&S, busbar_kernel::persistence::recovery_api::StoreError> {
        self.store
            .as_deref()
            .ok_or(busbar_kernel::persistence::recovery_api::StoreError::Failed)
    }

    pub async fn chain_break(
        &self,
        admin: &Grant<AdminVerb>,
        actor: &str,
        granted: VerbScope,
        now: u64,
    ) -> Result<(), Refusal> {
        self.admit(KernelVerb::ChainBreak, actor, granted, now)?;
        self.bound_store()
            .map_err(store_error_into_refusal)?
            .chain_break(admin)
            .await
            .map_err(store_error_into_refusal)
    }

    /// `backup_ref` is the reference the request body names, `None` when it names no usable one.
    /// The call is admitted first and only then validated, so a malformed body is refused
    /// (`Validation`) after it has spent its budget unit, like every other refused write: refused
    /// before admission it would be an audited write that spends nothing.
    pub async fn store_restore(
        &self,
        admin: &Grant<AdminVerb>,
        actor: &str,
        granted: VerbScope,
        now: u64,
        backup_ref: Option<&str>,
    ) -> Result<(), Refusal> {
        self.admit(KernelVerb::StoreRestore, actor, granted, now)?;
        let backup_ref =
            backup_ref.ok_or(Refusal::new(RefusalStep::Verify, ReasonCode::Validation))?;
        self.bound_store()
            .map_err(store_error_into_refusal)?
            .store_restore(admin, backup_ref)
            .await
            .map_err(store_error_into_refusal)
    }
}

#[cfg(test)]
#[path = "tests/verbs_tests.rs"]
mod tests;
