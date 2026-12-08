// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Complete serving ownership, lent to operations rather than plugin instances.
use super::{Caller, KernelServices, Nest, NestDone, NestRoute, NEST_NO_UNIT};
use std::sync::Arc;

/// The lifetime of one actually opened native plane's execution admission. This confers no
/// legacy service declarations; the native port's Needs and intent owners retain those policies.
/// Root keeps the lease with the opened port in its complete serving generation.
pub struct NativeInvocationAdmission {
    core: Arc<KernelServices>,
    caller: Caller,
}

impl Drop for NativeInvocationAdmission {
    fn drop(&mut self) {
        self.core
            .native_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(self.caller.incarnation());
    }
}

impl KernelServices {
    /// Called by root after the native plane opened and its driver accepted its route declaration.
    /// The sealed Caller is the very same handle retained by that driver, never another issuance
    /// of the same namespace. A failed/retired candidate drops the returned lease.
    pub fn admit_native_invocation(
        self: &Arc<Self>,
        caller: &Caller,
    ) -> Result<NativeInvocationAdmission, &'static str> {
        if caller.kind() != busbar_contract::kinds::codes::KindCode::Plane {
            return Err("native invocation owner is not a plane");
        }
        match self
            .native_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(caller.incarnation().clone())
        {
            std::collections::hash_map::Entry::Occupied(_) => {
                return Err("native invocation owner already admitted");
            }
            // The instance's lane is spelled here, once as it is admitted: every unit it runs
            // shares this text.
            std::collections::hash_map::Entry::Vacant(seat) => {
                seat.insert(crate::off_path::host_services::instance_lane(
                    caller.namespace(),
                ));
            }
        }
        Ok(NativeInvocationAdmission {
            core: Arc::clone(self),
            caller: caller.clone(),
        })
    }

    fn invocation_admitted(&self, caller: &Caller) -> bool {
        self.native_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(caller.incarnation())
            || self.facts(caller).is_some()
    }

    /// The lane text of `caller`'s admitted instance (its native invocation lease, or its declared
    /// facts), shared; `None` when it is admitted by neither.
    fn invocation_lane(&self, caller: &Caller) -> Option<busbar_contract::kept::Text> {
        let native = self
            .native_invocations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(caller.incarnation())
            .cloned();
        native.or_else(|| self.admitted_lane(caller))
    }
}

/// Root constructs this only after its immutable dispatch snapshot is complete.
/// The route owns that snapshot; instances in it retain only core services.
/// Core persistence cannot be installed after a service has been shared.
///
/// ```compile_fail,E0599
/// use busbar_kernel::{host_services::KernelServices, persistence::facade::CoreStore};
/// use std::sync::Arc;
/// fn attach(host: &KernelServices, store: Arc<CoreStore>) {
///     host.attach_persistence(store);
/// }
/// ```
///
/// The same constructor-only rule applies to executors.
///
/// ```compile_fail,E0599
/// use busbar_kernel::host_services::{KernelServices, Offload};
/// use std::sync::Arc;
/// fn attach(host: &KernelServices, executor: Arc<dyn Offload>) {
///     host.attach_executor(executor);
/// }
/// ```
pub struct ServingGeneration {
    core: Arc<KernelServices>,
    route: Arc<dyn NestRoute>,
    routing_generation: Option<crate::registry::Generation>,
}

impl ServingGeneration {
    pub fn new(core: Arc<KernelServices>, route: Arc<dyn NestRoute>) -> Self {
        Self {
            core,
            route,
            routing_generation: None,
        }
    }

    /// Native snapshot construction refuses counter exhaustion rather than assigning FIRST or
    /// borrowing mutable metadata from a later publication.
    pub fn try_new(
        core: Arc<KernelServices>,
        route: Arc<dyn NestRoute>,
    ) -> Result<Self, crate::registry::GenerationExhausted> {
        Ok(Self {
            core,
            route,
            routing_generation: Some(crate::registry::Generation::allocate()?),
        })
    }

    pub fn routing_generation(&self) -> Option<crate::registry::Generation> {
        self.routing_generation
    }

    pub fn core(&self) -> &Arc<KernelServices> {
        &self.core
    }
}

/// Execution authority for one admitted unit and instance in one generation.
/// Retaining a numeric request ID alone never constructs this authority.
#[derive(Clone)]
pub struct InvocationContext {
    data_gate: Option<Arc<crate::auth::native_data::NativeDataEffectGate>>,
    generation: Arc<ServingGeneration>,
    caller: Caller,
    unit: u64,
    record: Arc<crate::host_units::UnitRecord>,
    phase: Arc<crate::plane_driver::request_admission::AdmissionPhase>,
    signed_authority: Option<Arc<crate::governance::current_credential::VerifiedKeyAuthority>>,
    /// The instance's own lane text, shared from its admission: never spelled per unit.
    lane: busbar_contract::kept::Text,
}

/// One hook notification's authority ([`InvocationContext::hook_grant`]): the exact request it
/// was taken from, and nothing a caller can build. One stage event's taps share one grant.
#[derive(Clone)]
pub(crate) struct HookGrant {
    record: Arc<crate::host_units::UnitRecord>,
}

impl InvocationContext {
    pub fn new(
        generation: Arc<ServingGeneration>,
        caller: Caller,
        unit: u64,
    ) -> Result<Self, &'static str> {
        let lane = generation
            .core
            .invocation_lane(&caller)
            .ok_or(super::NOT_ADMITTED)?;
        let record = generation
            .core
            .units()
            .invocation_record(unit, &caller)
            .ok_or(NEST_NO_UNIT)?;
        let phase = generation
            .core
            .units()
            .invocation_phase(unit, &caller, &record)
            .ok_or(NEST_NO_UNIT)?;
        let data_gate = generation
            .core
            .units()
            .invocation_data_gate(unit, &caller, &record)
            .ok_or(NEST_NO_UNIT)?;
        let signed_authority = generation
            .core
            .units()
            .invocation_signed_authority(unit, &caller, &record);
        Ok(Self {
            data_gate,
            generation,
            caller,
            lane,
            unit,
            record,
            phase,
            signed_authority,
        })
    }

    pub fn generation(&self) -> &Arc<ServingGeneration> {
        &self.generation
    }

    pub fn unit(&self) -> u64 {
        self.unit
    }

    /// The verified key of the exact record this context checked at admission. A later numeric
    /// unit lookup cannot replace the principal used by hooks, budgets or nested authorization.
    pub fn principal(&self) -> Option<&Arc<busbar_contract::records::VirtualKey>> {
        self.record.principal.as_ref()
    }

    pub(crate) fn signed_authority(
        &self,
    ) -> Option<&Arc<crate::governance::current_credential::VerifiedKeyAuthority>> {
        self.signed_authority.as_ref()
    }

    pub fn instance(&self) -> &str {
        self.caller.namespace()
    }

    /// The instance's name as shared text: the caller's own name, shared, never copied.
    pub fn instance_name(&self) -> busbar_contract::kept::Text {
        busbar_contract::kept::Text::from(Arc::clone(self.caller.namespace()))
    }

    /// The instance's own lane, `<instance><PLANE_LANE_SEP>`, as the shared text its admission
    /// spelled once: a unit's money reads it rather than spelling its own.
    pub(crate) fn instance_lane(&self) -> &busbar_contract::kept::Text {
        &self.lane
    }

    pub fn is_live(&self) -> bool {
        self.accepts(&self.caller)
    }

    /// Release this exact registered allocation; a later unit reusing its number is untouched.
    pub fn retire(&self) {
        self.generation
            .core
            .units()
            .ended_if_record(self.unit, &self.record);
    }

    /// Required before effectful host services; pre-admission keeps only read prerequisites.
    pub fn effects_allowed(&self) -> bool {
        self.is_live()
            && self.phase.effects_allowed()
            && self
                .data_gate
                .as_ref()
                .is_none_or(|gate| gate.effects_allowed())
    }

    pub(crate) fn admission_phase(
        &self,
    ) -> &crate::plane_driver::request_admission::AdmissionPhase {
        &self.phase
    }

    /// The request is a verified one on a route that opens no unit
    /// (`UnitRecords::admitted_unbilled`): it exists so the route's hooks have a request to run
    /// under. It is never a unit to bill, and a pending admission never belongs to it.
    pub(crate) fn opens_no_unit(&self) -> bool {
        self.phase.opens_no_unit()
    }

    /// Where the records of this request's hooks are kept when it opens no unit to hold them
    /// (`NativeDataEffectGate::unbilled`); `None` for any other request.
    pub(crate) fn hook_records(&self) -> Option<Arc<crate::plane_driver::port_hooks::HookRecords>> {
        self.data_gate.as_ref().and_then(|gate| gate.records())
    }

    pub(crate) fn same_unit(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.record, &other.record)
            && Arc::ptr_eq(&self.generation, &other.generation)
            && self.caller.same_incarnation(&other.caller)
            && Arc::ptr_eq(&self.phase, &other.phase)
    }

    /// Whether core may call one of the operator's hooks for this request now. A hook is heard
    /// in two places and nowhere else: once the request's walk is resolved and before its money
    /// is asked (a hook that refuses has then spoken before any unit is opened), and while the
    /// request's unit runs. Before the walk is resolved the key's grant of it has not been judged,
    /// and no hook is shown the request. A DATA request adds its own conditions
    /// ([`crate::auth::native_data::NativeDataEffectGate::hooks_allowed`]): one that selected
    /// resources runs under its descriptor's authority alone and is never shown to a hook.
    pub(crate) fn hooks_allowed(&self) -> bool {
        if !self.is_live() {
            return false;
        }
        let before_money = self.phase.before_money();
        if !before_money && !self.phase.effects_allowed() {
            return false;
        }
        self.data_gate
            .as_ref()
            .is_none_or(|gate| gate.hooks_allowed(before_money))
    }

    /// The authority for one hook notification, taken while the request allows its hooks. The
    /// notification itself runs detached and may start after the request has ended (the
    /// response-stage tap of a refusal always does): it is handed over under this grant, which
    /// is the request's own and cannot be made any other way.
    pub(crate) fn hook_grant(&self) -> Option<HookGrant> {
        self.hooks_allowed().then(|| HookGrant {
            record: Arc::clone(&self.record),
        })
    }

    /// Keep hook work on the exact retained generation's bounded executor, including after
    /// the request stops waiting for a tap or an expired call.
    pub(crate) fn offload_hook(&self, job: Box<dyn FnOnce() + Send>) -> Result<(), &'static str> {
        if !self.hooks_allowed() {
            return Err(NEST_NO_UNIT);
        }
        self.run_hook(job)
    }

    /// [`Self::offload_hook`] for a notification whose authority was taken when it was fired.
    pub(crate) fn offload_granted_hook(
        &self,
        grant: &HookGrant,
        job: Box<dyn FnOnce() + Send>,
    ) -> Result<(), &'static str> {
        if !Arc::ptr_eq(&grant.record, &self.record) {
            return Err(NEST_NO_UNIT);
        }
        self.run_hook(job)
    }

    fn run_hook(&self, job: Box<dyn FnOnce() + Send>) -> Result<(), &'static str> {
        self.generation
            .core
            .workers()
            .ok_or(super::NO_WORKERS)?
            .run(job);
        Ok(())
    }

    pub fn accepts(&self, caller: &Caller) -> bool {
        self.caller.incarnation() == caller.incarnation()
            && self.generation.core.invocation_admitted(caller)
            && self
                .generation
                .core
                .units()
                .invocation_record(self.unit, caller)
                .is_some_and(|record| Arc::ptr_eq(&record, &self.record))
    }

    /// The parent core binds to one call of hook `hook`, which holds the `child_dispatch` grant
    /// `grant`, made for this unit (DESIGN-REFINE section 23, [`crate::hook_child::serving`]):
    /// the unit, its depth, the principal and ancestry core recorded for it, the unit's one set
    /// of hook children and their cancellation, and this unit's own nested dispatch. `None` for
    /// a request that opens no unit, or a unit that has ended: its hook's CHILD step is DENIED.
    pub(crate) fn hook_child_parent(
        &self,
        hook: &Arc<str>,
        grant: &Arc<crate::hook_child::Grant>,
    ) -> Option<Arc<crate::hook_child::ChildParent>> {
        if self.opens_no_unit() || !self.is_live() {
            return None;
        }
        let units = self.generation.core.units();
        let (children, cancellation) = units.hook_children(self.unit, &self.record)?;
        Some(Arc::new(crate::hook_child::ChildParent {
            hook: Arc::clone(hook),
            grant: Some(Arc::clone(grant)),
            unit: self.unit,
            depth: self.record.depth,
            principal: self.record.principal.clone(),
            ancestry: units.child_ancestry(self.unit),
            cancellation,
            children,
            route: self.clone(),
        }))
    }

    /// The process admission the physical request holds, which every unit nested under it shares;
    /// `None` for a request no listener's DATA path registered.
    pub fn request(&self) -> Option<&crate::limits::process_admission::RequestLease> {
        self.data_gate.as_ref().map(|gate| gate.request())
    }

    /// The rates and arrival of a request whose hooks are heard now and whose money is still to be
    /// asked; `None` once it was asked.
    pub(crate) fn unasked_terms(&self) -> Option<&(Arc<crate::cost::CostBasis>, u64)> {
        self.phase.unasked_terms()
    }

    /// Run a hook's child, `nest` as the CHILD step built it, as this unit's own nested unit. A
    /// child under the operator's grant is run exactly where the hook that asks for it is heard
    /// ([`Self::hooks_allowed`]: once the walk is resolved, before the money or after it), for a
    /// request that opens a unit. A nest with no grant needs a unit that may take effects and is no
    /// DATA admission. Anything else is refused with [`NEST_NO_UNIT`] before the root sees it. The
    /// child's grant, deadline and cancellation ride in `nest`. `done` is called exactly once
    /// with the child's reply.
    pub fn nest_child(&self, nest: Nest, done: NestDone) {
        let allowed = if nest.constraints.is_some() {
            !self.opens_no_unit() && self.hooks_allowed()
        } else {
            self.data_gate.is_none() && self.effects_allowed()
        };
        if !allowed {
            done(super::NestReply::Unserved(NEST_NO_UNIT));
            return;
        }
        let retained = self.clone();
        self.generation.core.dispatch_child(
            self.clone(),
            &self.generation.route,
            nest,
            Box::new(move |reply| {
                let _context = retained;
                done(reply);
            }),
        );
    }
}

#[cfg(test)]
impl InvocationContext {
    /// The plain nest of this unit, with no hook authority: one level deeper, under the
    /// principal and ancestry core recorded for the unit. Tests hand it to [`Self::nest_child`].
    pub(crate) fn plane_nest(&self, ask: super::NestAsk) -> Nest {
        Nest {
            parent: self.unit,
            depth: self.record.depth.saturating_add(1),
            principal: self.record.principal.clone(),
            ask,
            ancestry: self.generation.core.units().child_ancestry(self.unit),
            constraints: None,
        }
    }
}
