// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native children use the selected immutable route table, checked invocation owner and the
//! parent's actual money admission. No credential, spent ticket or verified principal is copied
//! to a child.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::records::VirtualKey;
use busbar_contract::UnitKey;
use busbar_kernel::guest::{Claimant, GuestList, Matched};
use busbar_kernel::host_services::{InvocationContext, KernelServices, Nest, NestReply};
use busbar_kernel::host_units::UnitRecord;
use busbar_kernel::plane_driver::port::{HttpHead, HttpIn, ServeIn, Served};
use busbar_kernel::plane_driver::port_auth::{Credentials, Principal};
use busbar_kernel::plane_driver::port_billing::{end_of, PortBilling};
use busbar_kernel::plane_driver::port_egress::{PortUpstream, SessionFacts};
use busbar_kernel::plane_driver::port_serve::{Ran, SessionRun};
use busbar_kernel::plane_driver::port_session::{ClientSink, SessionError, ToClient};
use busbar_kernel::plane_driver::HeadFields;
use busbar_plugin_abi::host_side::caller::BoxFut;

use super::{DispatchSnapshot, NEST_INPUT_FULL, NEST_PARENT_GONE, NEST_REPLY_MAX, NEST_UNREAD};

/// A host-bound child whose grant's target is no member its seat's walk reaches, or whose spend cap
/// cannot be set: refused before anything is walked.
const CONSTRAINTS_UNAVAILABLE: &str = "native child target and spend constraints are not available";
const PARENT_ADMISSION: &str = "native child has no live parent billing admission";
/// A child nested after its parent's budget is spent: refused, nothing opened, nothing charged.
const OVER_BUDGET: &str = "over_budget: the budget this request was admitted on is spent";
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

/// The generation's serving planes, as [`busbar_kernel::hook_child::check_grant`] reads them.
struct ServedPlanes<'a> {
    nests: &'a NativeNests,
    seats: &'a [GrantSeat<'a>],
}

impl ServedPlanes<'_> {
    /// What these planes declare for `grant`: whether a seat's plane is written under its root
    /// term, and, for the one route this table selects for its operation and target (when that
    /// route is the named plane's own), whether the route's walk reaches its bound member.
    fn served(
        &self,
        grant: &busbar_kernel::hook_child::Grant,
    ) -> busbar_kernel::hook_child::ServedGrant {
        let term = grant.plane.as_str();
        busbar_kernel::hook_child::ServedGrant {
            declares_term: self.seats.iter().any(|seat| seat.term == term),
            routes: self
                .nests
                .selected(&grant.operation, &grant.target)
                .and_then(|(seat, _)| self.seats.get(seat))
                .filter(|seat| seat.term == term)
                .map(|seat| {
                    seat.walk
                        .is_some_and(|walk| walk.reaches_member(&grant.target_binding))
                })
                .into_iter()
                .collect(),
        }
    }
}

impl NativeNests {
    fn selected(&self, method: &str, target: &str) -> Option<(usize, u32)> {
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

    /// THE CHILD GRANT CHECK at the generation's boot gate (DESIGN-REFINE section 23): each hook's
    /// `child_dispatch` grant judged by [`busbar_kernel::hook_child::check_grant`] against the
    /// planes this table serves. `seats` are the generation's seats in seat order. The CHILD step is
    /// routed by its target through this same table ([`Self::selected`]), so a grant is admitted
    /// only when that route is the named plane's own and its walk reaches the bound member; the
    /// first grant refused, by hook name, refuses the generation.
    pub(crate) fn admit_child_grants<'g>(
        &self,
        grants: impl IntoIterator<Item = (&'g str, &'g busbar_kernel::hook_child::Grant)>,
        seats: &[GrantSeat<'_>],
    ) -> Result<(), String> {
        let mut grants: Vec<_> = grants.into_iter().collect();
        grants.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let planes = ServedPlanes { nests: self, seats };
        for (hook, grant) in grants {
            busbar_kernel::hook_child::check_grant(hook, grant, &planes.served(grant))?;
        }
        Ok(())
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
        Some(Self::run(snapshot, context, nest, seat, route).await)
    }

    async fn run(
        snapshot: Arc<DispatchSnapshot>,
        context: &InvocationContext,
        nest: &Nest,
        seat: usize,
        route: u32,
    ) -> NestReply {
        let seat = &snapshot.served.ports[seat];
        let core = context.generation().core();
        let parent_owned = snapshot
            .served
            .ports
            .iter()
            .any(|parent| context.accepts(parent.driver.caller()));
        if context.unit() != nest.parent || !parent_owned || !Arc::ptr_eq(core, seat.driver.core())
        {
            return NestReply::Unserved(NEST_PARENT_GONE);
        }
        let Some(parent) = core.units().get(nest.parent) else {
            return NestReply::Unserved(NEST_PARENT_GONE);
        };
        let (key, creds) = match child_admission(&parent, nest) {
            Ok(admitted) => admitted,
            Err(why) => return NestReply::Unserved(why),
        };
        let key = &key;
        let Some(frame) = snapshot
            .frames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&nest.parent)
            .cloned()
        else {
            return NestReply::Unserved(NEST_PARENT_GONE);
        };
        // A host-bound child (a hook's child grant, LEDGER S-R11) walks only the grant's target: its
        // seat's walk confined to that one member of its pool, its spend capped at the grant's
        // budget. A target the walk cannot reach, or a seat that forwards nothing, serves it
        // nothing: never the whole pool, never an unconstrained ordinary request.
        let bound = match &nest.constraints {
            None => None,
            Some(constraints) => {
                let grant = &constraints.grant;
                let Some(walk) = seat
                    .upstream
                    .as_ref()
                    .filter(|walk| walk.reaches_member(&grant.target_binding))
                else {
                    return NestReply::Unserved(CONSTRAINTS_UNAVAILABLE);
                };
                let walk: Arc<dyn PortUpstream> = Arc::new(BoundWalk {
                    inner: Arc::clone(walk),
                    member: grant.target_binding.as_str().into(),
                });
                Some((walk, grant.max_budget_micros))
            }
        };
        let Some(billing) = &snapshot.served.billing else {
            return NestReply::Unserved(PARENT_ADMISSION);
        };
        // A child unit opens only while its node's journal can record its money.
        if let Some(Err(_)) = snapshot.post.node().map(|node| node.money_gate()) {
            return NestReply::Unserved(MONEY_UNRECORDABLE);
        }
        let request = frame.request.clone();
        // This is an independent retained input copy. Reserve from the same admitted
        // request before allocating, and let its Bytes backing own the credit thereafter.
        let body = match request.copy_input(&nest.ask.body) {
            Ok(body) => body.into_bytes(),
            Err(_) => return NestReply::Unserved(NEST_INPUT_FULL),
        };
        let unit = match billing.child(
            UnitKey::new(nest.parent),
            key,
            &seat.instance,
            seat.driver.usage_classes(),
        ) {
            Ok(unit) => unit,
            Err(busbar_contract::caps::ReasonCode::OverBudget) => {
                return NestReply::Unserved(OVER_BUDGET)
            }
            Err(_) => return NestReply::Unserved(PARENT_ADMISSION),
        };
        let id = unit.ctx.key;
        // The bound child's one unit is capped before anything is walked; a cap that cannot be
        // set serves nothing and its unit is settled unspent.
        if let Some((_, ceiling)) = &bound {
            if billing.limit_spend(id, *ceiling).is_err() {
                billing.settle(id, end_of(503, false));
                return NestReply::Unserved(CONSTRAINTS_UNAVAILABLE);
            }
        }
        let reply = Arc::new(Reply {
            state: Mutex::new(ReplyState::default()),
            bound: NEST_REPLY_MAX,
            owner: Some(Child {
                snapshot: Arc::clone(&snapshot),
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
        let result = seat
            .driver
            .serve(ServeIn {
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
                now_s: busbar_kernel::store::now(),
                unit: Some(unit),
                upstream: match &bound {
                    Some((walk, _)) => Some(Arc::clone(walk)),
                    None => seat.upstream.clone(),
                },
                client: Some(Arc::clone(&reply) as Arc<dyn ClientSink>),
                carrier: seat.carrier.clone(),
                intents: Arc::clone(&seat.intents),
                models: Vec::new(),
                // A host-bound child ends at its grant's deadline (never later than the asking
                // chain's); an ordinary child states none of its own.
                deadline: nest.constraints.as_ref().map(|c| c.deadline),
            })
            .await;
        match result {
            Ok(Served::Refused(items)) => {
                reply
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .ran = false;
                reply.items(items.items);
            }
            Ok(Served::Ran(ran)) => {
                reply.items(ran.client);
            }
            Err(_) => return NestReply::Failed(NEST_UNREAD),
        }
        reply.answer()
    }
}

/// What a child is admitted on, from its live parent's record and the nest's claim: the parent's
/// key, whose money admission the child spends, and the credentials the child is served with.
/// A nest that is not exactly one level deeper, or whose claimed principal is not the very key
/// the parent was admitted under (a forged principal), is refused.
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
    // A child presents no credential and is never authenticated as its parent (#105): a route
    // that requires a principal refuses it 401 before its plane runs, as 1.5.5 did. No explicit
    // delegation exists for an ordinary child; the parent's key is only its money admission.
    Ok((
        Arc::clone(key),
        Credentials {
            bearer: None,
            principal: Principal::Anonymous,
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
                ToClient::Body(bytes) | ToClient::Msg { bytes, .. } => state.body.extend(bytes),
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
