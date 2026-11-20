// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use busbar_contract::records::VirtualKey;
use busbar_contract::services::HookAsk;

use crate::inflight::SHARDS;

/// What a unit's hook stage answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageAnswer {
    /// Every hook asked passed (a gate), or none from there on rewrote (a rewrite chain).
    Pass,
    /// Hook `index` of the rewrite chain rewrote the request: the rewrite document.
    Rewrote {
        /// The hook's index in the chain.
        index: u32,
        /// `{"messages", "tools"}`.
        rewrite: Vec<u8>,
    },
    /// A hook stopped it: its clamped status and sanitised words.
    Stop {
        /// The status.
        status: u16,
        /// The words.
        words: String,
    },
    /// The stage could not run (its runtime is gone).
    Failed(&'static str),
}

pub type StageDone = Box<dyn FnOnce(StageAnswer) + Send>;

pub trait UnitHookStage: Send + Sync {
    fn instance(&self) -> &str;

    fn call(self: Arc<Self>, ask: HookAsk, done: StageDone);

    fn scan(self: Arc<Self>, content: Vec<u8>, done: StageDone);
}

/// One unit in flight.
#[derive(Debug, Clone, Default)]
pub struct UnitRecord {
    /// The unit's verified principal; `None` = the deployment is ungoverned.
    pub principal: Option<Arc<VirtualKey>>,
    /// How deep the unit is nested: `0` for a unit a caller sent, one more than its parent's for a
    /// unit `unit.nest` ran (the depth cap reads it).
    pub depth: u32,
}

/// What the kernel holds for one unit: its record, the hook stage its route leg stated, and the
/// caller credential it lends its passthrough member (the caller-credential lending), held while
/// the unit runs and dropped (zeroised) at its end.
#[derive(Default)]
struct UnitEntry {
    signed_authority: Option<Arc<crate::governance::current_credential::VerifiedKeyAuthority>>,
    data_gate: Option<Arc<crate::auth::native_data::NativeDataEffectGate>>,
    admission_phase: Option<Arc<crate::plane_driver::request_admission::AdmissionPhase>>,
    invocation_owner: Option<busbar_contract::services::Incarnation>,
    child_ancestry: Vec<Arc<str>>,
    prepared: Option<crate::host_outbound::Prepared>,
    outbound: Option<crate::host_outbound::Bound>,
    record: Option<Arc<UnitRecord>>,
    stage: Option<Arc<dyn UnitHookStage>>,
    lent: Option<crate::auth::CallerCredential>,
    /// What admitted the unit, for `ticket.take`: `Some(Some(record))` the record of the ticket
    /// the gate spent admitting it, `Some(None)` a key; `None` never stated, or taken. The unit's
    /// end drops what was never taken.
    ticket: Option<Option<Vec<u8>>>,
    /// The unit's hook children and the cancellation they run under (DESIGN-REFINE section 23):
    /// made when a hook holding a `child_dispatch` grant is first called for the unit, cancelled
    /// when the unit ends. `None` = no such hook was called.
    hook_children: Option<HookChildren>,
}

/// One unit's hook children ([`UnitRecords::hook_children`]).
pub(crate) type HookChildren = (
    Arc<crate::hook_child::UnitChildren>,
    Arc<crate::hook_child::Cancellation>,
);

impl UnitEntry {
    /// The unit ended: a hook child still running for it is cancelled.
    fn end(self) {
        if let Some(phase) = self.admission_phase {
            phase.end();
        }
        if let Some((_, cancellation)) = self.hook_children {
            cancellation.cancel();
        }
    }

    fn generic_effects_allowed(&self) -> bool {
        self.data_gate.is_none() && self.effects_allowed()
    }

    fn effects_allowed(&self) -> bool {
        self.admission_phase
            .as_ref()
            .is_some_and(|phase| phase.effects_allowed())
            && self
                .data_gate
                .as_ref()
                .is_none_or(|gate| gate.effects_allowed())
    }
}

pub struct UnitRecords {
    shards: Vec<Mutex<HashMap<u64, UnitEntry>>>,
}

impl Default for UnitRecords {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
        }
    }
}

impl std::fmt::Debug for UnitRecords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnitRecords").finish_non_exhaustive()
    }
}

impl UnitRecords {
    fn lock(&self, unit: u64) -> MutexGuard<'_, HashMap<u64, UnitEntry>> {
        self.shards[(unit as usize) & (SHARDS - 1)]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn admitted(&self, unit: u64, record: UnitRecord) {
        let mut units = self.lock(unit);
        let entry = units.entry(unit).or_default();
        entry.signed_authority = None;
        entry.data_gate = None;
        entry.invocation_owner = None;
        entry.admission_phase = Some(Arc::new(
            crate::plane_driver::request_admission::AdmissionPhase::admitted(),
        ));
        entry.record = Some(Arc::new(record));
    }

    /// Bind execution authority to the exact opened instance at checked admission.
    pub fn admitted_for(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
        record: UnitRecord,
    ) {
        let mut units = self.lock(unit);
        let entry = units.entry(unit).or_default();
        entry.signed_authority = None;
        entry.data_gate = None;
        entry.invocation_owner = Some(caller.incarnation().clone());
        entry.admission_phase = Some(Arc::new(
            crate::plane_driver::request_admission::AdmissionPhase::admitted(),
        ));
        entry.record = Some(Arc::new(record));
    }

    /// Allocate invocation identity without granting monetary or effectful execution authority.
    /// Existing entries are never replaced, including a reused numeric unit identifier.
    pub fn pre_admitted_for(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
        record: UnitRecord,
    ) -> bool {
        if unit == 0 || record.principal.is_none() {
            return false;
        }
        let mut units = self.lock(unit);
        let std::collections::hash_map::Entry::Vacant(slot) = units.entry(unit) else {
            return false;
        };
        slot.insert(UnitEntry {
            invocation_owner: Some(caller.incarnation().clone()),
            admission_phase: Some(Arc::new(
                crate::plane_driver::request_admission::AdmissionPhase::pending(),
            )),
            record: Some(Arc::new(record)),
            ..Default::default()
        });
        true
    }

    /// DATA registration installs its closed physical gate in the same vacant-entry transaction.
    pub(crate) fn pre_admitted_data(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
        record: UnitRecord,
        gate: Arc<crate::auth::native_data::NativeDataEffectGate>,
    ) -> Option<Arc<UnitRecord>> {
        if unit == 0 || record.principal.is_none() {
            return None;
        }
        let mut units = self.lock(unit);
        let std::collections::hash_map::Entry::Vacant(slot) = units.entry(unit) else {
            return None;
        };
        let record = Arc::new(record);
        slot.insert(UnitEntry {
            invocation_owner: Some(caller.incarnation().clone()),
            admission_phase: Some(Arc::new(
                crate::plane_driver::request_admission::AdmissionPhase::pending(),
            )),
            record: Some(record.clone()),
            data_gate: Some(gate),
            ..Default::default()
        });
        Some(record)
    }

    /// Register a verified request on a route that opens no unit, so the route's hooks have an
    /// invocation to run under. Its phase is the one that hears hooks and allows nothing else
    /// (`AdmissionPhase::unbilled`): no effect, no nested unit, and no monetary allocation can be
    /// made from it. `gate`: the physical request whose liveness and deadline its hooks are
    /// judged by; `None` only where there is no physical request (a kernel test). A verified
    /// key is required, and an existing entry is never replaced.
    pub(crate) fn admitted_unbilled(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
        record: UnitRecord,
        gate: Option<Arc<crate::auth::native_data::NativeDataEffectGate>>,
    ) -> Option<Arc<UnitRecord>> {
        if unit == 0 || record.principal.is_none() {
            return None;
        }
        let mut units = self.lock(unit);
        let std::collections::hash_map::Entry::Vacant(slot) = units.entry(unit) else {
            return None;
        };
        let record = Arc::new(record);
        slot.insert(UnitEntry {
            invocation_owner: Some(caller.incarnation().clone()),
            admission_phase: Some(Arc::new(
                crate::plane_driver::request_admission::AdmissionPhase::unbilled(),
            )),
            record: Some(record.clone()),
            data_gate: gate,
            ..Default::default()
        });
        Some(record)
    }

    pub(crate) fn invocation_data_gate(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
        record: &Arc<UnitRecord>,
    ) -> Option<Option<Arc<crate::auth::native_data::NativeDataEffectGate>>> {
        let units = self.lock(unit);
        let entry = units.get(&unit)?;
        if entry.invocation_owner.as_ref()? != caller.incarnation()
            || !Arc::ptr_eq(entry.record.as_ref()?, record)
        {
            return None;
        }
        Some(entry.data_gate.clone())
    }

    /// Consume one actual signed verification into a fresh unit, deriving its principal here.
    /// No caller-supplied key or existing context may be paired with this authority.
    pub fn pre_admitted_signed_for(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
        authority: crate::auth::SignedRequestAuthority,
        depth: u32,
    ) -> bool {
        if unit == 0 {
            return false;
        }
        let mut units = self.lock(unit);
        let std::collections::hash_map::Entry::Vacant(slot) = units.entry(unit) else {
            return false;
        };
        let Some(authority) = authority.claim() else {
            return false;
        };
        slot.insert(UnitEntry {
            record: Some(Arc::new(UnitRecord {
                principal: Some(authority.original_key().clone()),
                depth,
            })),
            signed_authority: Some(authority),
            invocation_owner: Some(caller.incarnation().clone()),
            admission_phase: Some(Arc::new(
                crate::plane_driver::request_admission::AdmissionPhase::pending(),
            )),
            ..Default::default()
        });
        true
    }

    pub(crate) fn invocation_signed_authority(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
        record: &Arc<UnitRecord>,
    ) -> Option<Arc<crate::governance::current_credential::VerifiedKeyAuthority>> {
        let units = self.lock(unit);
        let entry = units.get(&unit)?;
        if entry.invocation_owner.as_ref()? != caller.incarnation()
            || !Arc::ptr_eq(entry.record.as_ref()?, record)
        {
            return None;
        }
        entry.signed_authority.clone()
    }

    pub(crate) fn invocation_phase(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
        record: &Arc<UnitRecord>,
    ) -> Option<Arc<crate::plane_driver::request_admission::AdmissionPhase>> {
        let units = self.lock(unit);
        let entry = units.get(&unit)?;
        if entry.invocation_owner.as_ref()? != caller.incarnation()
            || !Arc::ptr_eq(entry.record.as_ref()?, record)
        {
            return None;
        }
        entry.admission_phase.clone()
    }

    pub(crate) fn invocation_record(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
    ) -> Option<Arc<UnitRecord>> {
        let units = self.lock(unit);
        let entry = units.get(&unit)?;
        (entry.invocation_owner.as_ref()? == caller.incarnation())
            .then(|| entry.record.clone())
            .flatten()
    }

    /// Whether `unit` is a verified request's registration on a route that opens no unit
    /// ([`Self::admitted_unbilled`]): it exists for the route's hooks alone and allows no
    /// effect, so no host service may write under it (a work or record write owned by its
    /// principal). Before such registrations existed the number named no entry at all.
    pub(crate) fn opens_no_unit(&self, unit: u64) -> bool {
        self.lock(unit)
            .get(&unit)
            .and_then(|entry| entry.admission_phase.as_ref())
            .is_some_and(|phase| phase.opens_no_unit())
    }

    pub fn set_child_ancestry(&self, unit: u64, ancestry: Vec<Arc<str>>) {
        self.lock(unit).entry(unit).or_default().child_ancestry = ancestry;
    }
    pub fn child_ancestry(&self, unit: u64) -> Vec<Arc<str>> {
        self.lock(unit)
            .get(&unit)
            .map(|e| e.child_ancestry.clone())
            .unwrap_or_default()
    }
    /// The hook children of `unit` while `record` is its current record: the one slot set and
    /// cancellation every hook call of the unit shares, made on the first ask. `None` when the
    /// unit has ended or its number now holds another record.
    pub(crate) fn hook_children(
        &self,
        unit: u64,
        record: &Arc<UnitRecord>,
    ) -> Option<HookChildren> {
        let mut units = self.lock(unit);
        let entry = units.get_mut(&unit)?;
        if !Arc::ptr_eq(entry.record.as_ref()?, record) {
            return None;
        }
        let (children, cancellation) = entry.hook_children.get_or_insert_with(Default::default);
        Some((Arc::clone(children), Arc::clone(cancellation)))
    }
    pub fn ended(&self, unit: u64) {
        let removed = self.lock(unit).remove(&unit);
        if let Some(entry) = removed {
            entry.end();
        }
    }

    /// Retire only the captured allocation, never a later record reusing its numeric key.
    pub(crate) fn ended_if_record(&self, unit: u64, record: &Arc<UnitRecord>) {
        let removed = {
            let mut units = self.lock(unit);
            if units
                .get(&unit)
                .and_then(|entry| entry.record.as_ref())
                .is_some_and(|current| Arc::ptr_eq(current, record))
            {
                units.remove(&unit)
            } else {
                None
            }
        };
        if let Some(entry) = removed {
            entry.end();
        }
    }

    /// Generic host effects cannot borrow a descriptor-only DATA admission.
    pub(crate) fn generic_effects_allowed(
        &self,
        unit: u64,
        caller: &busbar_contract::services::Caller,
    ) -> bool {
        let units = self.lock(unit);
        units.get(&unit).is_some_and(|entry| {
            entry.generic_effects_allowed()
                && entry.record.is_some()
                && entry
                    .invocation_owner
                    .as_ref()
                    .is_none_or(|owner| owner == caller.incarnation())
        })
    }

    pub fn prepare_outbound(&self, unit: u64, prepared: crate::host_outbound::Prepared) -> bool {
        let mut shard = self.lock(unit);
        let Some(entry) = shard.get_mut(&unit).filter(|entry| {
            entry.generic_effects_allowed()
                && entry.record.as_ref().is_some_and(|r| r.principal.is_some())
        }) else {
            return false;
        };
        if entry.prepared.is_some() {
            return false;
        }
        entry.outbound = None;
        entry.prepared = Some(prepared);
        true
    }

    pub fn take_prepared(&self, unit: u64) -> Option<crate::host_outbound::Prepared> {
        self.lock(unit)
            .get_mut(&unit)
            .filter(|entry| entry.generic_effects_allowed())?
            .prepared
            .take()
    }

    /// Retain a binding only while this authenticated unit is live.
    pub fn bind_outbound(&self, unit: u64, bound: crate::host_outbound::Bound) -> bool {
        let mut shard = self.lock(unit);
        let Some(entry) = shard.get_mut(&unit).filter(|entry| {
            entry.generic_effects_allowed()
                && entry.record.as_ref().is_some_and(|r| r.principal.is_some())
        }) else {
            return false;
        };
        entry.outbound = Some(bound);
        true
    }

    pub fn outbound(&self, unit: u64) -> Option<crate::host_outbound::Bound> {
        self.lock(unit)
            .get(&unit)
            .filter(|entry| entry.generic_effects_allowed())?
            .outbound
            .clone()
    }

    pub fn ticketed(&self, unit: u64, ticket: Option<Vec<u8>>) -> bool {
        match self.lock(unit).get_mut(&unit) {
            Some(entry) if entry.record.is_some() => {
                entry.ticket = Some(ticket);
                true
            }
            _ => false,
        }
    }

    pub fn take_ticket(&self, unit: u64) -> Option<Option<Vec<u8>>> {
        self.lock(unit)
            .get_mut(&unit)
            .filter(|entry| entry.generic_effects_allowed())?
            .ticket
            .take()
    }

    pub fn lend(&self, unit: u64, credential: crate::auth::CallerCredential) {
        self.lock(unit).entry(unit).or_default().lent = Some(credential);
    }

    pub fn staged(&self, unit: u64, stage: Arc<dyn UnitHookStage>) -> bool {
        match self.lock(unit).get_mut(&unit) {
            Some(entry) if entry.record.is_some() && entry.generic_effects_allowed() => {
                entry.stage.get_or_insert(stage);
                true
            }
            _ => false,
        }
    }

    #[must_use]
    pub fn stage(&self, unit: u64) -> Option<Arc<dyn UnitHookStage>> {
        let shard = self.lock(unit);
        let entry = shard
            .get(&unit)
            .filter(|e| e.record.is_some() && e.generic_effects_allowed())?;
        entry.stage.clone()
    }

    #[must_use]
    pub fn get(&self, unit: u64) -> Option<Arc<UnitRecord>> {
        self.lock(unit).get(&unit)?.record.clone()
    }
}

impl busbar_contract::conn::LendCredential for UnitRecords {
    fn lent(&self, unit: u64) -> Option<busbar_contract::SharedSecret> {
        self.lock(unit)
            .get(&unit)
            .filter(|entry| entry.generic_effects_allowed())?
            .lent
            .as_ref()
            .map(crate::auth::CallerCredential::lend)
    }
}
