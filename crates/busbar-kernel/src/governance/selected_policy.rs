// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Immutable selected-rate configuration. Compilation never creates dispatch authority,
//! consumes money, or owns rate counters. Only the authenticated current-policy resolver may
//! construct ResolvedSelectedRules; plain configuration and target metadata cannot do so.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::config::groups::{valid_selected_identifier, LimitMetric};
use crate::cost::CostBasis;
use crate::plane_driver::port_upstream::TargetIdentity;
use crate::plane_driver::PreparedRateAttempt;
use crate::state::App;

use super::current_credential::CurrentCredentialRefusal;
use super::selected_resource::RateMetric;

pub(crate) const MAX_APPLICABLE: usize = 32;

pub use crate::plane_driver::image_identity::PlaneImageIdentity;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SelectedTargetKind {
    Registration,
    Model,
}

/// Borrowed configuration facts from the candidate generation's actual target producers.
/// Root supplies CatalogPlan targets and admitted registration definitions with the image's
/// validated attempt-accounting capability. This is not selection or authentication authority.
#[derive(Clone, Copy, Debug)]
pub struct SelectedTargetConfig<'a> {
    pub instance: &'a str,
    pub kind: SelectedTargetKind,
    pub walk: &'a str,
    pub member: &'a str,
    pub resource: Option<&'a str>,
    pub attempt_accounting: bool,
}

#[derive(Clone)]
pub(crate) struct CompiledRule {
    // Shared into every resolved request: resolution clones the handles, never the text.
    pub(crate) group: Arc<str>,
    pub(crate) id: Arc<str>,
    pub(crate) instance: Box<str>,
    pub(crate) resource: Box<str>,
    pub(crate) metric: LimitMetric,
    pub(crate) threshold: u64,
    // None means this publication activates the scope. This avoids per-row mutation at swap.
    pub(crate) activated_minute: Option<u64>,
}

/// Which (instance, resource) the generation's actual targets offer, and whether every target
/// of it accounts its attempts. Derived once from the targets the generation compiled against
/// and shared by every policy of that generation: a group-only change (admin group create,
/// replace, delete, mint auto-provisioning) keeps the same targets, so it re-prepares its rules
/// against this, never against a guess. Holds no routing, member or credential fact.
pub(crate) type Availability = BTreeMap<Box<str>, BTreeMap<Box<str>, bool>>;

/// Configuration compiled before the publication gate. It retains only its predecessor's
/// identity marker and its generation's availability, never a policy history, targets map or
/// rate cells.
pub struct PendingSelectedPolicy {
    pub(crate) groups: BTreeMap<String, Vec<CompiledRule>>,
    pub(crate) cost: Arc<CostBasis>,
    pub(crate) available: Arc<Availability>,
    pub(crate) previous: Option<Arc<()>>,
}

pub struct SelectedPolicy {
    pub(crate) groups: BTreeMap<String, Vec<CompiledRule>>,
    cost: Arc<CostBasis>,
    pub(crate) available: Arc<Availability>,
    revision: u64,
    pub(crate) activated_minute: u64,
    pub(crate) identity: Arc<()>,
}

/// Current-policy refusal occurs before the governor owns any reservation or prepared token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SelectedPolicyRefusal {
    CurrentAuthority(CurrentCredentialRefusal),
    CurrentGroup(busbar_contract::caps::ReasonCode),
    StalePolicyTarget,
    InvalidBinding,
}

impl From<CurrentCredentialRefusal> for SelectedPolicyRefusal {
    fn from(cause: CurrentCredentialRefusal) -> Self {
        match cause {
            CurrentCredentialRefusal::ForeignAuthority => Self::InvalidBinding,
            other => Self::CurrentAuthority(other),
        }
    }
}

struct CurrentRequest<'a> {
    key: Arc<busbar_contract::records::VirtualKey>,
    seat: &'a crate::plane_driver::port::PortSeat,
}

impl SelectedPolicy {
    pub(crate) fn matches_cost(&self, cost: &Arc<CostBasis>) -> bool {
        Arc::ptr_eq(&self.cost, cost)
    }

    /// Resolve only under AppHandle's short admission gate, from its one current App load.
    /// This borrows the original attempt; refusal leaves its monetary custody untouched.
    pub(crate) fn resolve_current(
        &self,
        current: &App,
        prepared: &PreparedRateAttempt,
        now: u64,
    ) -> Result<ResolvedSelectedRules, SelectedPolicyRefusal> {
        use SelectedPolicyRefusal::{InvalidBinding, StalePolicyTarget};
        let receipt = prepared.receipt();
        let selected = prepared.selection();
        if !receipt.accepts_walk(selected.walk()) {
            return Err(InvalidBinding);
        }
        let origin = prepared.original_route().ok_or(InvalidBinding)?;
        if origin.route() != prepared.route() {
            return Err(InvalidBinding);
        }
        let CurrentRequest { key, seat } = self.current_request(current, receipt, origin, now)?;
        if !seat
            .request_routes
            .allows_current_selection(receipt, selected, &key)
        {
            return Err(StalePolicyTarget);
        }
        check_current_target(
            seat,
            selected.target(),
            selected.definition().ok_or(InvalidBinding)?,
        )?;
        self.bind_rows(&key, prepared.instance(), &seat.lane, prepared.resource())
    }

    /// One shared authentication/image check for reservation and read-only headroom.
    /// Refresh scheduling belongs outside the gate; current_key uses hydrated cached state.
    fn current_request<'a>(
        &self,
        current: &'a App,
        receipt: &crate::plane_driver::request_admission::AdmittedRequest,
        origin: &crate::plane_driver::route_identity::OriginalPlaneRoute,
        now: u64,
    ) -> Result<CurrentRequest<'a>, SelectedPolicyRefusal> {
        use SelectedPolicyRefusal::{InvalidBinding, StalePolicyTarget};
        if !current
            .selected_policy
            .as_ref()
            .is_some_and(|policy| std::ptr::eq(self, policy.as_ref()))
            || !Arc::ptr_eq(&self.cost, &current.cost)
        {
            return Err(InvalidBinding);
        }
        let governance = current.governance.as_ref().ok_or(InvalidBinding)?;
        if !receipt.is_live()
            || !receipt.matches_governance(governance)
            || !valid_selected_identifier(&receipt.key().id)
            || !valid_selected_identifier(receipt.context().instance())
            || !origin.accepts(receipt.context(), origin.route())
        {
            return Err(InvalidBinding);
        }
        let mut seats = current
            .port_seats
            .iter()
            .filter(|seat| seat.instance == receipt.context().instance());
        let seat = seats.next().ok_or(StalePolicyTarget)?;
        if seats.next().is_some() || !origin.matches_current(seat) {
            return Err(StalePolicyTarget);
        }
        // Installed only by one-shot original signed request registration. Unsupported native
        // provider current authority never falls back to a key lookup or signed generation.
        let key = receipt
            .signed_authority()
            .ok_or(InvalidBinding)?
            .current_key(governance, now, seat.audience.as_deref())
            .map_err(SelectedPolicyRefusal::from)?;
        if key.id != receipt.key().id {
            return Err(InvalidBinding);
        }
        Ok(CurrentRequest { key, seat })
    }

    /// `lane`: the instance's own lane (`PortSeat::lane`), shared into the result: a unit-count
    /// rule counts only the classes of its unit on that lane's plane.
    fn bind_rows(
        &self,
        key: &busbar_contract::records::VirtualKey,
        instance: &str,
        lane: &busbar_contract::kept::Text,
        resource: Option<&str>,
    ) -> Result<ResolvedSelectedRules, SelectedPolicyRefusal> {
        Ok(ResolvedSelectedRules {
            key_id: key.id.as_str().into(),
            instance: instance.into(),
            lane: lane.clone(),
            resource: resource.map(Arc::from),
            rows: self.applicable_rows(key, instance, resource)?,
        })
    }

    /// Pure row projection after the resolver has checked actual current authority. This
    /// cannot construct a bound result or reserve anything on its own.
    fn applicable_rows(
        &self,
        key: &busbar_contract::records::VirtualKey,
        instance: &str,
        resource: Option<&str>,
    ) -> Result<ResolvedRows, SelectedPolicyRefusal> {
        use busbar_contract::caps::ReasonCode;
        use SelectedPolicyRefusal::{CurrentGroup, InvalidBinding};
        let chain = self
            .cost
            .chain_for(key)
            .map_err(|_| CurrentGroup(ReasonCode::ScopeDenied))?;
        let mut rows = ResolvedRows::new();
        for &index in chain.group_indices() {
            let group = self.cost.groups().get(index).ok_or(InvalidBinding)?;
            if !group.enabled {
                return Err(CurrentGroup(ReasonCode::GroupFrozen));
            }
            let rules = self.groups.get(&group.name).ok_or(InvalidBinding)?;
            for rule in rules.iter().filter(|rule| {
                rule.instance.as_ref() == instance && Some(rule.resource.as_ref()) == resource
            }) {
                if rows.len() == MAX_APPLICABLE {
                    return Err(InvalidBinding);
                }
                let metric = match rule.metric {
                    LimitMetric::Requests => RateMetric::Requests,
                    LimitMetric::Unit(name) => RateMetric::Unit(name),
                    _ => return Err(InvalidBinding),
                };
                rows.push(ResolvedSelectedRule {
                    group_id: Arc::clone(&rule.group),
                    rule_id: Arc::clone(&rule.id),
                    metric,
                    threshold: rule.threshold,
                });
            }
        }
        Ok(rows)
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn activated_minute(&self) -> u64 {
        self.activated_minute
    }
    pub fn cost_generation(&self) -> u64 {
        self.cost.generation()
    }
}

fn check_current_target(
    seat: &crate::plane_driver::port::PortSeat,
    original: &crate::plane_driver::port_upstream::Candidate,
    original_definition: &crate::upstreams::UpstreamDef,
) -> Result<(), SelectedPolicyRefusal> {
    use SelectedPolicyRefusal::{InvalidBinding, StalePolicyTarget};
    if original
        .resource
        .as_deref()
        .is_some_and(|value| !valid_selected_identifier(value))
    {
        return Err(InvalidBinding);
    }
    let target = seat
        .upstream
        .as_ref()
        .and_then(|upstream| upstream.target(original.walked(), &original.qualified_member))
        .ok_or(StalePolicyTarget)?;
    if target.identity != original.identity
        || target.resource != original.resource
        || target.provider != original.provider
        || target.base_path != original.base_path
        || target.flags != original.flags
        || target.params != original.params
        || (matches!(
            original.identity,
            TargetIdentity::Registration | TargetIdentity::RegistrationDialect(_)
        ) && target.registered_upstream.as_deref() != Some(original.upstream.as_ref()))
    {
        return Err(StalePolicyTarget);
    }
    let current_definition = target
        .definition
        .as_ref()
        .ok_or(StalePolicyTarget)?
        .as_arc();
    if original_definition.resource != original.resource
        || current_definition.resource != target.resource
        || !compatible_definition(original_definition, current_definition)
    {
        return Err(StalePolicyTarget);
    }
    Ok(())
}

/// Compare actual retained destination policy, not a plane projection or Arc identity.
/// The selected pair already fixes target identity; model allocation names may change when
/// unrelated routes are inserted. Registration names are checked separately by the resolver.
fn compatible_definition(
    original: &crate::upstreams::UpstreamDef,
    current: &crate::upstreams::UpstreamDef,
) -> bool {
    use crate::upstreams::{StdioCommand, UpstreamDef, UpstreamTls};
    let UpstreamDef {
        name: _,
        resource,
        allow_private,
        url,
        command,
        tls,
        auth,
        insecure_transport,
    } = original;
    let UpstreamTls {
        pin_spki,
        client_identity,
        trust,
    } = tls;
    resource == &current.resource
        && allow_private == &current.allow_private
        && url == &current.url
        && auth == &current.auth
        && insecure_transport == &current.insecure_transport
        && pin_spki == &current.tls.pin_spki
        && client_identity == &current.tls.client_identity
        && match (trust, &current.tls.trust) {
            (None, None) => true,
            (Some(a), Some(b)) => a.sha256 == b.sha256 && a.der == b.der,
            _ => false,
        }
        && match (command, &current.command) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                let StdioCommand {
                    argv,
                    env,
                    cwd,
                    pin,
                    idle_s,
                } = a;
                argv == &b.argv
                    && env == &b.env
                    && cwd == &b.cwd
                    && pin == &b.pin
                    && idle_s == &b.idle_s
            }
            _ => false,
        }
}

impl PendingSelectedPolicy {
    pub(crate) fn matches_candidate(
        &self,
        cost: &Arc<CostBasis>,
        previous: Option<&SelectedPolicy>,
    ) -> bool {
        Arc::ptr_eq(&self.cost, cost)
            && match (&self.previous, previous) {
                (None, None) => true,
                (Some(expected), Some(actual)) => Arc::ptr_eq(expected, &actual.identity),
                _ => false,
            }
    }

    /// Install only on the owned initial App before AppHandle exists. Reload replacement
    /// must use AppHandle's publication gate and the actual predecessor instead.
    pub fn install_initial(self, app: &mut App) -> Result<(), &'static str> {
        if app.selected_policy.is_some()
            || self.previous.is_some()
            || !Arc::ptr_eq(&self.cost, &app.cost)
        {
            return Err("initial selected policy does not belong to this unpublished App");
        }
        let governance = app
            .governance
            .as_ref()
            .ok_or("initial selected policy requires the application's shared governance")?;
        let minute = governance
            .selected_rates()
            .activation_minute()
            .map_err(|_| "initial selected policy activation clock is unavailable")?;
        app.selected_policy = Some(Arc::new(self.activate(None, 1, minute)?));
        Ok(())
    }

    /// O(1) move at the actual publication boundary, after sampling the shared governor clock.
    /// Root must use its admission gate and atomically publish the resulting complete App.
    pub fn activate(
        self,
        previous: Option<&SelectedPolicy>,
        revision: u64,
        minute: u64,
    ) -> Result<SelectedPolicy, &'static str> {
        let same_predecessor = match (&self.previous, previous) {
            (None, None) => true,
            (Some(expected), Some(actual)) => Arc::ptr_eq(expected, &actual.identity),
            _ => false,
        };
        if !same_predecessor
            || revision == 0
            || previous.is_some_and(|old| revision <= old.revision || minute < old.activated_minute)
        {
            return Err("selected policy publication has a stale predecessor, revision or clock");
        }
        Ok(SelectedPolicy {
            groups: self.groups,
            cost: self.cost,
            available: self.available,
            revision,
            activated_minute: minute,
            identity: Arc::new(()),
        })
    }
}

/// Only the current authenticated resolver in this module may construct this bound result.
/// No public constructor or raw key/rule-vector adapter exists.
/// A request's applicable rows: at most MAX_APPLICABLE (32), eight inline.
type ResolvedRows = smallvec::SmallVec<[ResolvedSelectedRule; 8]>;

pub(crate) struct ResolvedSelectedRules {
    key_id: Arc<str>,
    instance: Arc<str>,
    /// The instance's own lane, shared with its seat (a handle, never a copy of the text).
    lane: busbar_contract::kept::Text,
    resource: Option<Arc<str>>,
    rows: ResolvedRows,
}

pub(crate) struct ResolvedSelectedRule {
    group_id: Arc<str>,
    rule_id: Arc<str>,
    metric: RateMetric,
    threshold: u64,
}

impl ResolvedSelectedRules {
    pub(crate) fn key_id(&self) -> &str {
        &self.key_id
    }
    pub(crate) fn instance(&self) -> &str {
        &self.instance
    }
    pub(crate) fn resource(&self) -> Option<&str> {
        self.resource.as_deref()
    }
    pub(crate) fn rows(&self) -> &[ResolvedSelectedRule] {
        &self.rows
    }
    pub(crate) fn key_handle(&self) -> &Arc<str> {
        &self.key_id
    }
    pub(crate) fn instance_handle(&self) -> &Arc<str> {
        &self.instance
    }
    /// The instance's own lane: the plane a unit-count rule's classes are counted on.
    pub(crate) fn lane(&self) -> &busbar_contract::kept::Text {
        &self.lane
    }
    pub(crate) fn resource_handle(&self) -> Option<&Arc<str>> {
        self.resource.as_ref()
    }
}

impl ResolvedSelectedRule {
    #[cfg(test)]
    pub(crate) fn group_id(&self) -> &str {
        &self.group_id
    }
    pub(crate) fn group_handle(&self) -> &Arc<str> {
        &self.group_id
    }
    pub(crate) fn rule_handle(&self) -> &Arc<str> {
        &self.rule_id
    }
    pub(crate) fn metric(&self) -> RateMetric {
        self.metric
    }
    pub(crate) fn threshold(&self) -> u64 {
        self.threshold
    }
}

#[cfg(test)]
#[path = "tests/selected_policy.rs"]
mod tests;
