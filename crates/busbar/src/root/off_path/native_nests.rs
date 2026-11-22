// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The serving generation's native nested-route table, built off the request path: once per
//! published generation, by [`DataRoutes::new`] (itself called from `off_path::serve` while the
//! generation is composed, before it goes live). The request path (`serve::native_nests`) only
//! matches against what this built.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::route::{method_bit, PATH_EXACT, PATH_PATTERN};
use busbar_kernel::guest::{Claimant, GuestList, Line, LineAuth, Route};
use busbar_kernel::plane_driver::port_routes::PortRoutes;

use crate::root::serve::native_nests::{GrantSeat, NativeNests};
use crate::root::serve::{DataRoutes, DispatchSnapshot, GenerationNests};

impl DataRoutes {
    pub(crate) fn new(snapshot: DispatchSnapshot) -> Result<Arc<Self>, String> {
        let snapshot = Arc::new(snapshot);
        let native = Arc::new(NativeNests::new(&snapshot)?);
        let kernel = snapshot
            .served
            .ports
            .first()
            .map(|seat| Arc::clone(seat.driver.core()));
        let generation = match kernel {
            Some(kernel) => {
                if snapshot
                    .served
                    .ports
                    .iter()
                    .any(|seat| !Arc::ptr_eq(&kernel, seat.driver.core()))
                {
                    return Err("listener planes do not share the same core services".into());
                }
                let runtime =
                    tokio::runtime::Handle::try_current().map_err(|error| error.to_string())?;
                Some(Arc::new(
                    busbar_kernel::host_services::ServingGeneration::try_new(
                        kernel,
                        Arc::new(GenerationNests {
                            routes: Arc::clone(&snapshot),
                            native: Arc::clone(&native),
                            runtime,
                            detached: busbar_kernel::detached::worker_detached(),
                        }),
                    )
                    .map_err(|_| "native routing generation counter exhausted".to_owned())?,
                ))
            }
            None => None,
        };
        Ok(Arc::new(Self {
            snapshot,
            generation,
            native,
        }))
    }

    /// Refuse this generation when a hook's `child_dispatch` grant (`hooks.<name>.child_dispatch`)
    /// names what its serving planes do not serve ([`NativeNests::admit_child_grants`]). A seat's
    /// plane is the root term its section is written under, by the start grammar.
    pub(crate) fn admit_child_grants(
        &self,
        hooks: &busbar_kernel::config::hooks::HookRegistry,
    ) -> Result<(), String> {
        let grammar = crate::root::boot::images::start_images_grammar();
        let seats: Vec<GrantSeat<'_>> = (self.served.ports.iter())
            .map(|seat| GrantSeat {
                term: grammar.map_or(seat.instance.as_str(), |grammar| {
                    grammar.section_key_of(&seat.instance)
                }),
                walk: seat.upstream.as_deref(),
            })
            .collect();
        let grants = (hooks.iter())
            .filter_map(|(name, hook)| Some((name.as_str(), hook.child_dispatch.as_ref()?)));
        self.native.admit_child_grants(grants, &seats)
    }
}

impl NativeNests {
    pub(crate) fn new(snapshot: &DispatchSnapshot) -> Result<Self, String> {
        let ports: Vec<_> = snapshot
            .served
            .ports
            .iter()
            .map(|seat| (seat.instance.as_str(), seat.driver.routes()))
            .collect();
        Self::from_guests(snapshot.guests.lines(), &ports)
    }

    /// The nest table of a generation whose sealed guest list already holds the ports' own data
    /// lines (the native listener mounts them, each with its effective chain): those lines give way
    /// to the nest's own line for the same route, and a port data route with no line there (a route
    /// the listener left unmounted) is no nest destination either.
    pub(in crate::root) fn from_guests(
        guests: &[Line],
        ports: &[(&str, &PortRoutes)],
    ) -> Result<Self, String> {
        let mounted: Vec<(&str, u32)> = guests
            .iter()
            .filter_map(|line| port_data(line, ports))
            .collect();
        let others = guests
            .iter()
            .filter(|line| port_data(line, ports).is_none())
            .cloned()
            .collect();
        Self::seal(others, ports, |instance, route| {
            mounted.iter().any(|(i, r)| *i == instance && *r == route)
        })
    }

    /// `mounted`: whether a port's data route (instance, route id) is served at all.
    pub(in crate::root) fn seal(
        mut lines: Vec<Line>,
        ports: &[(&str, &PortRoutes)],
        mounted: impl Fn(&str, u32) -> bool,
    ) -> Result<Self, String> {
        let mut destinations = BTreeMap::new();
        for (seat, (instance, routes)) in ports.iter().enumerate() {
            for route in routes.data.iter().filter(|r| mounted(instance, r.route)) {
                // Match exactly the verbs exposed by the native HTTP data mount.
                let methods = crate::root::port_mount::methods_of(route.methods)
                    .iter()
                    .fold(0, |mask, method| mask | method_bit(method.as_str()));
                if methods == 0 {
                    continue;
                }
                let key = (instance.to_string(), route.route);
                if destinations.insert(key, seat).is_some()
                    || lines.iter().any(|line| {
                        line.claimant == Claimant::Plane(instance.to_string())
                            && line.route.rung == route.route
                    })
                {
                    return Err("native nested route repeats an admitted plane route".into());
                }
                lines.push(Line {
                    route: Route {
                        methods,
                        path_form: if route.pattern.contains('{') {
                            PATH_PATTERN
                        } else {
                            PATH_EXACT
                        },
                        path: route.pattern.to_string(),
                        fields: Vec::new(),
                        rung: route.route,
                    },
                    claimant: Claimant::Plane(instance.to_string()),
                    dialect: 0,
                    auth: LineAuth::None,
                    upgrade: None,
                    offered: busbar_contract::route::AuthPoints::EMPTY,
                });
            }
        }
        let guests = GuestList::seal(lines)
            .map_err(|why| format!("native nested route table refused: {why:?}"))?;
        Ok(Self {
            guests,
            destinations,
        })
    }
}

/// The (instance, route id) of a port's own data line; None for every other line.
fn port_data<'l>(line: &'l Line, ports: &[(&str, &PortRoutes)]) -> Option<(&'l str, u32)> {
    let Claimant::Plane(instance) = &line.claimant else {
        return None;
    };
    ports
        .iter()
        .any(|(name, routes)| {
            *name == instance.as_str() && routes.data.iter().any(|r| r.route == line.route.rung)
        })
        .then_some((instance.as_str(), line.route.rung))
}

/// The child grant check runs once per generation, at its boot gate ([`DataRoutes::admit_child_grants`],
/// from `min3_listener_plan`), never per request.
impl NativeNests {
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
