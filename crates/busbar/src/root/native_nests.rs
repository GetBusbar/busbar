// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native children use the selected immutable route table, checked invocation owner and the
//! parent's actual money admission. No credential or spent ticket is copied to a child. An
//! ordinary child is served with no identity; a host-bound child (a hook's `child_dispatch`
//! grant, DESIGN-REFINE section 23) is served as its parent's recorded principal, approved by the
//! operator's grant alone.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::caps::ReasonCode;
use busbar_contract::records::VirtualKey;
use busbar_contract::UnitKey;
use busbar_kernel::guest::{Claimant, GuestList, Matched};
use busbar_kernel::hook_child::{Grant, CHILD_OVER_CAP, CHILD_TIMED_OUT, CHILD_UNAVAILABLE};
use busbar_kernel::host_services::{InvocationContext, KernelServices, Nest, NestReply};
use busbar_kernel::host_units::UnitRecord;
use busbar_kernel::plane_driver::port::{HttpHead, HttpIn, ServeIn, Served};
use busbar_kernel::plane_driver::port_auth::{Credentials, Principal, Subject};
use busbar_kernel::plane_driver::port_billing::{end_of, PortBilling};
use busbar_kernel::plane_driver::port_egress::{PortUpstream, SessionFacts};
use busbar_kernel::plane_driver::port_serve::{Ran, SessionRun};
use busbar_kernel::plane_driver::port_session::{ClientSink, SessionError, ToClient};
use busbar_kernel::plane_driver::{AuditSink, CoreAudit, HeadFields};
use busbar_plugin_sdk::fail::refused::R_BUDGET;
use busbar_plugin_sdk::host_side::caller::BoxFut;

use super::{
    DispatchFrame, DispatchSnapshot, NEST_INPUT_FULL, NEST_PARENT_GONE, NEST_REPLY_MAX, NEST_UNREAD,
};

/// A host-bound child on a seat whose walk forwards nothing (it cannot be confined to the grant's
/// target), or whose spend cap cannot be set: refused before anything is walked.
const CONSTRAINTS_UNAVAILABLE: &str = "native child target and spend constraints are not available";
/// A host-bound child whose grant binds a member its route's walk does not reach (bound outside
/// the group): Approve refuses it, before anything opens.
const SCOPE_DENIED: &str =
    "scope_denied: the child's grant binds no member its route's walk reaches";
/// A host-bound child whose selected route is not its grant's own (plane, operation and target):
/// unserved, before anything opens.
const ROUTE_NOT_GRANTED: &str = "native child route is not the one its grant names";
/// An ordinary child whose selected route another plane instance claims (BUSBAR-7113): plane
/// isolation refuses it before anything opens. Only the operator's grant crosses planes.
pub(crate) const NEST_CROSS_CLAIM: &str =
    "cross_claim: the nested route is claimed by another plane instance and no grant names it";
/// The one audit record of a host-bound child ([`NativeNests::run`]).
const CHILD_AUDIT_ACTION: &str = "hook_child";
/// The one audit record of a refused ordinary child ([`NativeNests::run`]).
const NEST_REFUSED_ACTION: &str = "nest_refused";
const PARENT_ADMISSION: &str = "native child has no live parent billing admission";
/// A child nested after its parent's budget is spent: refused, nothing opened, nothing charged.
const OVER_BUDGET: &str = "over_budget: the budget this request was admitted on is spent";
/// A host-bound child one of its caller's other limits refuses: nothing opened, nothing charged.
const OVER_LIMIT: &str = "over_limit: the caller's limits refuse the child";
const MONEY_UNRECORDABLE: &str =
    "durability unavailable: the journal cannot record a child's money";

/// Built once before the serving generation is published. The same guest precedence rules
/// choose native and core claims; matching a core claim never falls through to a plane.
pub(crate) struct NativeNests {
    pub(crate) guests: GuestList,
    pub(crate) destinations: BTreeMap<(String, u32), usize>,
}

/// One serving seat as the child grant check reads it: the root term its plane's section is
/// written under, and the walk it forwards over (`None`: it forwards nothing).
pub(crate) struct GrantSeat<'a> {
    pub(crate) term: &'a str,
    pub(crate) walk: Option<&'a dyn PortUpstream>,
}

impl NativeNests {
    pub(crate) fn selected(&self, method: &str, target: &str) -> Option<(usize, u32)> {
        let path = target.split('?').next().unwrap_or_default();
        let Matched::Line(line) = self.guests.matched(method, path, &[]) else {
            return None;
        };
        let Claimant::Plane(instance) = &line.claimant else {
            return None;
        };
        self.destinations
            .get(&(instance.clone(), line.route.rung))
            .map(|seat| (*seat, line.route.rung))
    }

    /// `None` means this table selected no native destination: the nested unit is unserved. Every
    /// selected native refusal is terminal, with no fallback.
    pub(crate) async fn dispatch(
        &self,
        snapshot: Arc<DispatchSnapshot>,
        context: &InvocationContext,
        nest: &Nest,
    ) -> Option<NestReply> {
        let (seat, route) = self.selected(&nest.ask.verb, &nest.ask.target)?;
        Some(Self::run(snapshot, context, nest, seat, route, &CoreAudit).await)
    }

    /// One nested child. A host-bound child writes ONE audit record to `audit` whatever its
    /// outcome (DESIGN-REFINE section 23 step 6): its parent unit, the hook instance that asked
    /// (the last of its ancestry, as the CHILD step appends it) and its grant's revision.
    async fn run(
        snapshot: Arc<DispatchSnapshot>,
        context: &InvocationContext,
        nest: &Nest,
        seat: usize,
        route: u32,
        audit: &dyn AuditSink,
    ) -> NestReply {
        let reply = Self::run_child(&snapshot, context, nest, seat, route).await;
        let principal = nest.principal.as_ref().map_or("", |key| key.id.as_str());
        match (&nest.constraints, &reply) {
            // A refused ordinary child writes ONE record: its parent unit, the instance that asked
            // (the seat whose plane owns the parent, as `run_child` finds it; empty when none
            // does), the instance whose route it selected and why it was refused. One that is
            // served writes none.
            (None, NestReply::Unserved(why)) => {
                let asking = snapshot
                    .served
                    .ports
                    .iter()
                    .find(|own| context.accepts(own.driver.caller()))
                    .map_or("", |own| &*own.instance);
                let resource = crate::root::cold::nest_refused_resource(
                    &nest.parent,
                    &asking,
                    &snapshot.served.ports[seat].instance,
                    why,
                );
                audit.record(NEST_REFUSED_ACTION, &resource, "refused", principal);
            }
            (None, _) => {}
            (Some(constraints), _) => {
                let hook = nest.ancestry.last().map_or("", |hook| &**hook);
                let resource = crate::root::cold::nest_child_resource(
                    &nest.parent,
                    hook,
                    &constraints.grant.revision,
                );
                let outcome = match &reply {
                    NestReply::Answered { .. } => "answered",
                    NestReply::Unserved(_) => "refused",
                    NestReply::Failed(_) => "failed",
                };
                audit.record(CHILD_AUDIT_ACTION, &resource, outcome, principal);
            }
        }
        reply
    }

    async fn run_child(
        snapshot: &Arc<DispatchSnapshot>,
        context: &InvocationContext,
        nest: &Nest,
        seat: usize,
        route: u32,
    ) -> NestReply {
        let seat = &snapshot.served.ports[seat];
        let core = context.generation().core();
        // The seat whose plane instance owns the parent unit: the asking plane.
        let Some(own) = snapshot
            .served
            .ports
            .iter()
            .find(|parent| context.accepts(parent.driver.caller()))
        else {
            return NestReply::Unserved(NEST_PARENT_GONE);
        };
        if context.unit() != nest.parent || !Arc::ptr_eq(core, seat.driver.core()) {
            return NestReply::Unserved(NEST_PARENT_GONE);
        }
        // OWN CLAIM (plane isolation, enforced): an ordinary child is served only on a route its
        // own plane instance claims. Another instance's route, whatever its auth class, is reached
        // only through the operator's explicit grant (a host-bound child, confined below).
        if nest.constraints.is_none() && own.instance != seat.instance {
            busbar_kernel::diag_warn!(
                busbar_kernel::diagnostics::PLANE_NEST_CROSS_CLAIM,
                unit = nest.parent,
                asking = %own.instance,
                selected = %seat.instance,
                "a plane nested into a route another plane instance claims: refused"
            );
            return NestReply::Unserved(NEST_CROSS_CLAIM);
        }
        let Some(parent) = core.units().get(nest.parent) else {
            return NestReply::Unserved(NEST_PARENT_GONE);
        };
        let (key, creds) = match child_admission(&parent, nest) {
            Ok(admitted) => admitted,
            Err(why) => return NestReply::Unserved(why),
        };
        let key = &key;
        if let Some(constraints) = &nest.constraints {
            // A child of a parent already cancelled opens nothing.
            if constraints.cancellation.is_cancelled() {
                return NestReply::Unserved(NEST_PARENT_GONE);
            }
            // APPROVE (section 23 step 3): the operator's grant is the approval. The route this
            // table selected must be the grant's own; the caller's own grants are not consulted.
            let plane = seat.driver.root_term().unwrap_or(&seat.instance);
            if !grant_selects(&constraints.grant, nest, plane) {
                return NestReply::Unserved(ROUTE_NOT_GRANTED);
            }
        }
        // The parent's one process admission, which the child shares: the physical request's own on the data
        // listener, else the frame its mount retained.
        let frame = match context.request() {
            Some(request) => Some(DispatchFrame {
                request: request.clone(),
            }),
            None => snapshot
                .frames
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&nest.parent)
                .cloned(),
        };
        let Some(frame) = frame else {
            return NestReply::Unserved(NEST_PARENT_GONE);
        };
        // A host-bound child (a hook's child grant, LEDGER S-R11) walks only the grant's target: its
        // seat's walk confined to that one member of its member group, its spend capped at the grant's
        // budget. A seat that forwards nothing serves it nothing; a target the walk cannot reach
        // is denied its scope: never the whole member group, never an unconstrained ordinary request.
        let bound = match &nest.constraints {
            None => None,
            Some(constraints) => {
                let grant = &constraints.grant;
                let Some(walk) = seat.upstream.as_ref() else {
                    return NestReply::Unserved(CONSTRAINTS_UNAVAILABLE);
                };
                if !walk.reaches_member(&grant.target_binding) {
                    return NestReply::Unserved(SCOPE_DENIED);
                }
                let walk: Arc<dyn PortUpstream> = Arc::new(BoundWalk {
                    inner: Arc::clone(walk),
                    member: grant.target_binding.as_str().into(),
                });
                Some((walk, grant))
            }
        };
        let Some(billing) = &snapshot.served.billing else {
            return NestReply::Unserved(PARENT_ADMISSION);
        };
        // The child's ONE clock reading: the money gate judges at its monotonic reading (the gate
        // reads no clock of its own), and its wall seconds date the child's serve below.
        let at = busbar_kernel::store::Stamp::now();
        // A child unit opens only while its node's journal can record its money.
        let admitted = crate::root::plane_node::Node::money_instant(at.mono_ns);
        if let Some(Err(_)) = snapshot.post.node().map(|node| node.money_gate(admitted)) {
            return NestReply::Unserved(MONEY_UNRECORDABLE);
        }
        let request = frame.request.clone();
        // This is an independent retained input copy. Reserve from the same admitted
        // request before allocating, and let its Bytes backing own the credit thereafter.
        let body = match request.copy_input(&nest.ask.body) {
            Ok(body) => body.into_bytes(),
            Err(_) => return NestReply::Unserved(NEST_INPUT_FULL),
        };
        let opened = match &bound {
            Some((_, grant)) => billing.hook_child(context, seat, route, &grant.target_binding),
            None => billing.child(
                UnitKey::new(nest.parent),
                key,
                &seat.lane,
                seat.driver.usage_classes(),
            ),
        };
        let unit = match opened {
            Ok(unit) => unit,
            Err(ReasonCode::OverBudget) => return NestReply::Unserved(OVER_BUDGET),
            Err(ReasonCode::RateLimited | ReasonCode::GroupFrozen) => {
                return NestReply::Unserved(OVER_LIMIT)
            }
            // An outage: the CHILD step answers UNAVAILABLE, never DENIED.
            Err(ReasonCode::DurabilityUnavailable | ReasonCode::Drain) => {
                return NestReply::Unserved(CHILD_UNAVAILABLE)
            }
            Err(_) => return NestReply::Unserved(PARENT_ADMISSION),
        };
        let id = unit.ctx.key;
        // The bound child's one unit is capped before anything is walked; a cap that cannot be
        // set serves nothing and its unit is settled unspent.
        if let Some((_, grant)) = &bound {
            if billing.limit_spend(id, grant.max_budget_micros).is_err() {
                billing.settle(id, end_of(503, false));
                return NestReply::Unserved(CONSTRAINTS_UNAVAILABLE);
            }
        }
        let reply = Arc::new(Reply {
            state: Mutex::new(ReplyState::default()),
            bound: NEST_REPLY_MAX,
            owner: Some(Child {
                snapshot: Arc::clone(snapshot),
                core: Arc::clone(core),
                billing: billing.clone(),
                id,
            }),
        });
        core.units().admitted_for(
            id.get(),
            seat.driver.caller(),
            UnitRecord {
                principal: Some(Arc::clone(key)),
                depth: nest.depth,
                delegate: parent.delegate.clone(),
            },
        );
        core.units()
            .set_child_ancestry(id.get(), nest.ancestry.clone());
        core.units().ticketed(id.get(), None);
        snapshot
            .frames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.get(), frame);
        let invocation = match seat
            .driver
            .invocation(Arc::clone(context.generation()), id.get())
        {
            Ok(invocation) => invocation,
            Err(why) => return NestReply::Unserved(why),
        };
        let (path, query) = nest
            .ask
            .target
            .split_once('?')
            .unwrap_or((&nest.ask.target, ""));
        // A dropped waiter cannot assert that no work ran on the blocking session. Only an
        // explicit admission refusal below establishes the unspent result.
        reply
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ran = true;
        let serving = seat.driver.serve(ServeIn {
            request,
            admission: None,
            invocation: Some(invocation),
            route,
            http: HttpIn::new(
                HttpHead::Text {
                    method: nest.ask.verb.clone(),
                    path: path.into(),
                    query: query.into(),
                    headers: Vec::new(),
                },
                body,
                id.get(),
            ),
            creds,
            audience: seat.audience.as_deref().unwrap_or_default(),
            now_s: at.wall_ns / 1_000_000_000,
            unit: Some(unit),
            upstream: match &bound {
                Some((walk, _)) => Some(Arc::clone(walk)),
                None => seat.upstream.clone(),
            },
            client: Some(Arc::clone(&reply) as Arc<dyn ClientSink>),
            carrier: seat.carrier.clone(),
            intents: Arc::clone(&seat.intents),
            members: Vec::new(),
            // A host-bound child ends at its grant's deadline (never later than the asking
            // chain's); an ordinary child states none of its own.
            deadline: nest.constraints.as_ref().map(|c| c.deadline),
        });
        // A host-bound child ends when its parent is cancelled (section 23 step 5): the session is
        // dropped and its sink settles what it ran, as for a dropped waiter.
        let result = match nest.constraints.as_ref() {
            Some(constraints) => {
                tokio::select! {
                    biased;
                    () = constraints.cancellation.cancelled() => return NestReply::Failed(NEST_UNREAD),
                    // The grant's time bounds the child itself, not only the wait for it.
                    () = tokio::time::sleep_until(constraints.deadline.into()) => {
                        return NestReply::Failed(CHILD_TIMED_OUT)
                    }
                    result = serving => result,
                }
            }
            None => serving.await,
        };
        match result {
            Ok(Served::Refused(refused)) => {
                // A host-bound child cut at its spend cap ran: it is billed what it used and its
                // CHILD step answers LIMIT. Any other refusal ran nothing it is billed for.
                let cut = bound.is_some() && refused.decision.code == R_BUDGET;
                if !cut {
                    reply
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .ran = false;
                }
                reply.items(refused.items);
                if cut {
                    return NestReply::Failed(CHILD_OVER_CAP);
                }
            }
            Ok(Served::Ran(ran)) => {
                reply.items(ran.client);
            }
            Err(_) => return NestReply::Failed(NEST_UNREAD),
        }
        reply.answer()
    }
}

/// APPROVE FOR A HOST-BOUND CHILD (DESIGN-REFINE section 23 step 3): the nest asks exactly the
/// grant's operation and target, and the seat that serves it is the grant's plane, named as core
/// serves that plane (its section key: the instance name where the plane states no other root
/// term). Anything else is not the grant's route.
fn grant_selects(grant: &Grant, nest: &Nest, plane: &str) -> bool {
    grant.plane == plane && nest.ask.verb == grant.operation && nest.ask.target == grant.target
}

/// What a child is admitted on, from its live parent's record and the nest's claim: the parent's
/// key, whose money admission the child spends, and the credentials the child is served with.
/// A nest that is not exactly one level deeper, or whose claimed principal is not the very key
/// the parent was admitted under (a forged principal), is refused.
///
/// No credential is copied to any child. An ordinary child is served with no identity (#105,
/// SEC-NEST): a route that requires a principal refuses it. A host-bound child (it carries the
/// operator's grant, the explicit delegation) is served as its parent's recorded principal; its
/// route is the grant's ([`grant_selects`]) and its walk the grant's one member, so the caller
/// chooses nothing and gains nothing from it.
fn child_admission(
    parent: &UnitRecord,
    nest: &Nest,
) -> Result<(Arc<VirtualKey>, Credentials<'static>), &'static str> {
    let Some(key) = parent.principal.as_ref() else {
        return Err(PARENT_ADMISSION);
    };
    if nest.depth != parent.depth.saturating_add(1)
        || !nest
            .principal
            .as_ref()
            .is_some_and(|claimed| Arc::ptr_eq(key, claimed))
    {
        return Err(NEST_PARENT_GONE);
    }
    // An ordinary child is never authenticated as its parent (#105): a route that requires a
    // principal refuses it 401 before its plane runs, as 1.5.5 did; the parent's key is only its
    // money admission. The operator's grant is the one delegation that serves it as the parent.
    let principal = if nest.constraints.is_some() {
        Principal::Verified(Subject::Key(Arc::clone(key)))
    } else {
        Principal::Anonymous
    };
    Ok((
        Arc::clone(key),
        Credentials {
            bearer: None,
            principal,
            operator: false,
            signed: None,
        },
    ))
}

/// THE WALK OF A HOST-BOUND CHILD (LEDGER S-R11): its seat's walk, entered only through
/// [`PortUpstream::bound_walk`] and confined to the grant's one member. The seat's whole walk is
/// never reached through it.
struct BoundWalk {
    inner: Arc<dyn PortUpstream>,
    member: Box<str>,
}

impl PortUpstream for BoundWalk {
    fn reaches_member(&self, member: &str) -> bool {
        *self.member == *member && self.inner.reaches_member(member)
    }

    fn walk<'a>(
        &'a self,
        facts: SessionFacts,
        run: SessionRun<'a>,
    ) -> BoxFut<'a, Result<Ran, SessionError>> {
        self.inner.bound_walk(&self.member, facts, run)
    }
}

struct Child {
    snapshot: Arc<DispatchSnapshot>,
    core: Arc<KernelServices>,
    billing: PortBilling,
    id: UnitKey,
}

/// The sink owns the child registration and settlement, including while a detached blocking
/// port task outlives its awaiting future. Dropping the waiter cannot retire active authority.
struct Reply {
    state: Mutex<ReplyState>,
    bound: usize,
    owner: Option<Child>,
}

#[derive(Default)]
struct ReplyState {
    head: Option<(u16, HeadFields)>,
    body: Vec<u8>,
    held: usize,
    overflow: bool,
    ran: bool,
}

impl ClientSink for Reply {
    /// A nested reply is gathered in memory under its bound: items are taken at once and nothing waits.
    fn poll_items(
        &self,
        _cx: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        std::task::Poll::Ready(self.items(std::mem::take(items)))
    }
}

impl Reply {
    fn items(&self, items: Vec<ToClient>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.overflow {
            return false;
        }
        for item in items {
            let size = match &item {
                ToClient::Head { fields, .. } if state.head.is_none() => {
                    fields.iter().try_fold(0usize, |sum, (name, value)| {
                        sum.checked_add(name.len())?.checked_add(value.len())
                    })
                }
                ToClient::Body(bytes) | ToClient::Msg { bytes, .. } => Some(bytes.len()),
                _ => Some(0),
            };
            let Some(held) = size
                .and_then(|n| state.held.checked_add(n))
                .filter(|n| *n <= self.bound)
            else {
                state.overflow = true;
                state.body.clear();
                state.head = None;
                return false;
            };
            state.held = held;
            match item {
                ToClient::Head { status, fields } => {
                    state.head.get_or_insert((status, fields));
                }
                ToClient::Body(bytes) | ToClient::Msg { bytes, .. } => {
                    state.body.extend_from_slice(&bytes)
                }
                ToClient::Trailers(_) | ToClient::End => {}
            }
        }
        true
    }
}

impl Reply {
    fn answer(&self) -> NestReply {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.overflow {
            return NestReply::Failed(NEST_UNREAD);
        }
        let Some((status, fields)) = state.head.as_mut() else {
            return NestReply::Failed(NEST_UNREAD);
        };
        NestReply::Answered {
            status: u32::from(*status),
            fields: std::mem::take(fields),
            body: std::mem::take(&mut state.body),
        }
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let status = state.head.as_ref().map_or(502, |(status, _)| *status);
            owner
                .billing
                .settle(owner.id, end_of(u32::from(status), state.ran));
            owner.core.units().ended(owner.id.get());
            owner
                .snapshot
                .frames
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&owner.id.get());
        }
    }
}

#[cfg(test)]
#[path = "tests/native_nests.rs"]
mod tests;
