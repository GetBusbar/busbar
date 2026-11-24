// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code for the request-path `inbound` tree: a listener generation's native physical
//! plan and its route bindings, built once per listener generation, never per request.

use std::sync::Arc;

use busbar_contract::kinds::codes::KindCode;
use busbar_contract::services::Caller;
use busbar_ports::transport::TransportPort;

use crate::guest::{Claimant, GuestList, Line};
use crate::inbound::native::{BindError, NativeTarget, PhysicalPlan, RouteBinding, RouteTarget};
use crate::plane_driver::port_routes::Mounted;

// --- native physical plans: built once per listener generation by the root's assembly ---

impl RouteBinding {
    /// A plane route's binding, sealed when the root assembles a listener generation's physical
    /// plan (`busbar::root::min3_physical`), never per request.
    pub fn plane(
        line: Line,
        caller: Caller,
        mounted: Mounted,
        auth_instances: Vec<Box<str>>,
    ) -> Result<Self, BindError> {
        if caller.kind() != KindCode::Plane
            || !matches!(&line.claimant, Claimant::Plane(name) if name.as_str() == caller.namespace().as_ref())
            || line.route.rung != mounted.route
            || line.route.path != mounted.pattern.as_ref()
            || line.route.methods != mounted.methods
        {
            return Err(BindError::Routes);
        }
        Ok(Self {
            line,
            target: RouteTarget::Plane(NativeTarget {
                caller,
                mounted,
                auth_instances: auth_instances.into_boxed_slice(),
            }),
        })
    }
}

impl PhysicalPlan {
    /// A listener generation's physical plan, built once by the root's assembly
    /// (`busbar::root::min3_physical`), never per request.
    pub fn new(
        slot: Box<str>,
        transport: Arc<dyn TransportPort>,
        guests: GuestList,
        routes: Vec<RouteBinding>,
    ) -> Result<Self, BindError> {
        if slot.is_empty() {
            return Err(BindError::Slot);
        }
        if routes.len() != guests.lines().len() {
            return Err(BindError::Routes);
        }
        // Match complete sealed lines, including predicates, auth and upgrades. Every
        // sealed line has exactly one binding; no partial candidate is published.
        let mut ordered = Vec::with_capacity(routes.len());
        let mut remaining: Vec<_> = routes.into_iter().map(Some).collect();
        for line in guests.lines() {
            let mut matches = remaining.iter().enumerate().filter_map(|(at, route)| {
                route
                    .as_ref()
                    .filter(|route| &route.line == line)
                    .map(|_| at)
            });
            let at = matches.next().ok_or(BindError::Routes)?;
            if matches.next().is_some() {
                return Err(BindError::Routes);
            }
            ordered.push(Arc::new(
                remaining
                    .get_mut(at)
                    .and_then(Option::take)
                    .ok_or(BindError::Routes)?,
            ));
        }
        Ok(Self {
            slot,
            transport,
            guests,
            routes: ordered.into_boxed_slice(),
            unrouted: None,
        })
    }
}
