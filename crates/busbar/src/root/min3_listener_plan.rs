// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native listener topology from configured binds and actual D_LISTENER_SLOT suppliers.
//! This does not convert native ports into legacy framing claims or bind a socket.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::route::AuthPoints;
use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_kernel::auth::native_data::NativeDataRoute;
use busbar_kernel::auth::native_upgrade::NativeUpgradeRoute;
use busbar_kernel::plugin_routes::RouteKind;
use busbar_kernel::state::App;

use super::boot::ListenerNeeds;
use super::loader::boot::{BindOwner, InboundBind};
use super::min3_boot::transports::ServedTransport;
use super::min3_framers::NativeFramers;
use super::min3_physical::{assemble_admin_slot, assemble_slot, NativeSlots, SlotOwners};
use super::serve::{ChainAuth, CoreMount, Served};

pub(crate) struct NativeListenerPlan {
    needs: ListenerNeeds,
    suppliers: BTreeMap<String, ServedTransport>,
    /// The admitted instance declaring an HTTP upgrade word (D_UPGRADE_WORD; §12.27's upgrade target), if any.
    upgrade_target: Option<ServedTransport>,
    /// The routes served beside core's own on every data slot ([`CoreMount`]); none in production.
    core_mounts: Vec<CoreMount>,
}

impl std::fmt::Debug for NativeListenerPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeListenerPlan")
            .field("binds", &self.needs.binds.len())
            .field("slots", &self.suppliers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl NativeListenerPlan {
    pub(crate) fn new(needs: ListenerNeeds, framers: &NativeFramers) -> Result<Self, String> {
        if !needs.needs.is_empty() {
            return Err("native inbound Need routes have no complete physical producer".into());
        }
        if needs.root_required && !needs.binds.iter().any(|bind| bind.at == "listen") {
            return Err("required native root data bind is absent".into());
        }
        let mut suppliers = BTreeMap::new();
        let mut addresses = BTreeSet::new();
        for bind in &needs.binds {
            if bind.owner != BindOwner::Root
                || !matches!(bind.at.as_str(), "listen" | "admin_listen")
            {
                return Err(format!("{}: native listener class is unsupported", bind.at));
            }
            if !addresses.insert(bind.listen) {
                return Err("native listener binds share the same socket address".into());
            }
            if let std::collections::btree_map::Entry::Vacant(entry) =
                suppliers.entry(bind.at.clone())
            {
                entry.insert(framers.for_slot(&bind.at)?);
            }
        }
        Ok(Self {
            needs,
            suppliers,
            upgrade_target: framers.for_upgrade()?,
            core_mounts: Vec::new(),
        })
    }

    /// Serve `mounts` beside core's own routes on every data slot, as core lines: a test's own
    /// handlers, admitted, routed and answered by the real listener.
    #[cfg(test)]
    pub(crate) fn with_core_mounts(mut self, mounts: Vec<CoreMount>) -> Self {
        self.core_mounts = mounts;
        self
    }

    pub(crate) fn binds(&self) -> &[InboundBind] {
        &self.needs.binds
    }

    pub(crate) fn supplier(&self, slot: &str) -> Option<&ServedTransport> {
        self.suppliers.get(slot)
    }

    /// All slots must finish before the caller installs any map on the candidate App.
    pub(crate) fn assemble(
        &self,
        app: &App,
        served: &Served,
        owners: &SlotOwners,
    ) -> Result<NativeSlots, String> {
        // §12.27: every upgrade route is mounted (auth on the head, then 400/501 before any 101).
        // Handing one over is the connection supervisor's adopt step (`listener_native_handover.rs`,
        // owner decision 18): a candidate with upgrade routes and an admitted upgrade target is
        // served, and with no such instance every authorized upgrade request is answered 501.
        upgrades_honoured(
            served
                .ports
                .iter()
                .any(|seat| !seat.driver.routes().upgrade.is_empty()),
            self.upgrade_target.as_ref(),
        )?;
        let mut slots = BTreeMap::new();
        for (name, supplier) in &self.suppliers {
            let slot = if name == "admin_listen" {
                assemble_admin_slot(app, name, supplier.port.clone())?
            } else {
                // The export kind's public routes are served here as keyed core lines
                // (`core_lines`); an export instance's own routes are never mounted on the data
                // listener; another kind's data route has no producer and refuses the candidate.
                for route in app.plugin_routes.descriptors() {
                    if route.auth == RouteAuth::Admin {
                        continue;
                    }
                    if route.kind != RouteKind::Export {
                        return Err(
                            "native plugin Need routes have no complete physical producer".into(),
                        );
                    }
                    if !super::min3_physical::is_public_export(&route) {
                        tracing::warn!(
                            "{}",
                            unpublic_export_line(route.source_instance, route.path)
                        );
                    }
                }
                let core = core_lines(app, served);
                // The owners declare core's own lines, then the routes served beside them.
                let planned = core
                    .iter()
                    .map(|(path, method, auth)| (path, method, auth))
                    .chain(
                        self.core_mounts
                            .iter()
                            .map(|(path, method, auth, _)| (path, method, auth)),
                    );
                if !owners
                    .core
                    .iter()
                    .map(|(path, method, auth)| (path, method, auth))
                    .eq(planned)
                {
                    return Err(
                        "native listener core policy differs from the actual candidate mounts"
                            .into(),
                    );
                }
                if let Some(native) = &served.native {
                    if !Arc::ptr_eq(&native.auth, &owners.auth)
                        || !Arc::ptr_eq(&native.inventories, &owners.inventories)
                    {
                        return Err(
                            "native listener owners belong to another serving candidate".into()
                        );
                    }
                } else if !served.ports.is_empty() {
                    return Err("native served ports have no retained boot owners".into());
                }
                let (chain, built_in) = configured_chain(app, owners)?;
                let route_chains = route_chains(app, served, owners)?;
                // A core route that takes a data key is served: the data chain verifies its caller
                // (`listener_native_corekey.rs`), the handler is given the verified key, no unit.
                let served_core: Vec<_> = core.to_vec();
                let mounts = super::serve::data_mounts(
                    served.clone(),
                    &chain,
                    &built_in,
                    &route_chains,
                    &served_core,
                    &self.core_mounts,
                )?;
                // A hook's child_dispatch grant names a plane, route and member this generation
                // serves, or the generation is refused (DESIGN-REFINE section 23).
                mounts.data.admit_child_grants(&app.hook_registry)?;
                let guests = mounts.data.guests.clone();
                // The projection must not omit a declared route merely because its verbs
                // are unsupported by the actual HTTP mount. Assembly will check full masks.
                for seat in &served.ports {
                    // The admin listing lists only the routes mounted (PM D-ENGINE-OWNER-Q-2):
                    // the seat's driver keeps this generation's unmounted routes for it.
                    let mut unmounted = std::collections::BTreeSet::new();
                    for route in served_routes(seat) {
                        // A route that is not served is not mounted, by the ruling above.
                        let not_served = route_chains
                            .get(&seat.instance)
                            .and_then(|routes| routes.get(&route.route))
                            .is_some_and(Option::is_none);
                        if not_served {
                            unmounted.insert(route.route);
                        }
                        // A listing more than one plane declares is served on its first
                        // declarer's line (`port_mount::guest_lines`).
                        if not_served || mounts.data.listings.rides(&seat.instance, route.route) {
                            continue;
                        }
                        if !guests.lines().iter().any(|line| {
                            matches!(&line.claimant, busbar_kernel::guest::Claimant::Plane(instance) if instance == &seat.instance)
                                && line.route.rung == route.route
                                && line.route.methods == route.methods
                        }) {
                            return Err("native listener does not cover a complete declared plane route".into());
                        }
                    }
                    seat.driver.set_unmounted(unmounted);
                }
                assemble_slot(
                    app,
                    name,
                    supplier.port.clone(),
                    guests,
                    mounts,
                    owners,
                    self.upgrade_target.clone(),
                )?
            };
            slots.insert(name.clone(), slot);
        }
        if served
            .ports
            .iter()
            .any(|seat| served_routes(seat).next().is_some())
            && !self.suppliers.contains_key("listen")
        {
            return Err("native served data routes have no configured data listener".into());
        }
        Ok(slots)
    }
}

/// Upgrade routes are served only where every answer they can give is honest: with no admitted
/// upgrade target each authorized upgrade request is answered 501; with one, it would have to
/// be handed over, which the listener does (the hand-over is linked: owner decision 18). Kept as
/// the one place a candidate's upgrade routes are judged against its transports.
fn upgrades_honoured(
    _upgrades: bool,
    _upgrade_target: Option<&ServedTransport>,
) -> Result<(), String> {
    Ok(())
}

/// The routes a seat serves on the data listener: its data routes and its upgrade routes.
fn served_routes(
    seat: &busbar_kernel::plane_driver::port::PortSeat,
) -> impl Iterator<Item = &busbar_kernel::plane_driver::port_routes::Mounted> {
    let routes = seat.driver.routes();
    routes.data.iter().chain(&routes.upgrade)
}

/// The same actual root handlers and provisioning mounts used by PreparedListener.
pub(crate) fn core_lines(app: &App, served: &Served) -> Vec<(String, RouteMethod, RouteAuth)> {
    let mut core = busbar_kernel::base_data_core_lines(app);
    if let Some(native) = &served.native {
        core.extend(super::provisioning::route_lines(&native.provisioning));
        core.extend(super::connect_mount::route_lines(&native.connects));
    }
    // The protected-resource metadata of every seat bound to a resource under its public URL.
    core.extend(super::resource_metadata_mount::route_lines(&served.ports));
    core.extend(super::min3_physical::data_export_lines(app));
    core
}

/// The one line logged, at boot and on every apply, for an export instance's own route: it is not
/// public, so the data listener does not mount it.
pub(crate) fn unpublic_export_line(instance: &str, path: &str) -> String {
    format!(
        "export route '{instance}' {path} is not served on the data listener: only an export \
         instance's public routes are"
    )
}

/// The configured data chain's entries (its opened instances) and the built-in members it names.
fn configured_chain(
    app: &App,
    owners: &SlotOwners,
) -> Result<(Vec<ChainAuth>, Vec<String>), String> {
    let config = app
        .config_projection
        .as_ref()
        .and_then(|value| value.downcast_ref::<super::door_steps::DoorConfig>())
        .ok_or("native listener has no actual root configuration projection")?;
    let built_in = config
        .data_chain
        .iter()
        .filter(|name| busbar_kernel::auth::native_chain::BuiltIn::is(name))
        .cloned()
        .collect();
    Ok((chain_points(owners, &config.data_chain)?, built_in))
}

/// One opened auth instance as the route rule reads it: its configured name and the D_CRED_HEADER
/// names its image declares.
pub(crate) struct Reader<'a> {
    pub(crate) name: &'a str,
    pub(crate) cred_headers: &'a [Box<str>],
}

impl Reader<'_> {
    fn reads(&self, header: &str) -> bool {
        self.cred_headers
            .iter()
            .any(|declared| declared.eq_ignore_ascii_case(header))
    }
}

/// The opened auth instances, in opening order, that a plane route's chain may be chosen from.
/// SECURITY: an instance opened only for the admin chain (named in `auth.admin_auth`, not in the
/// data chain, not named by any route's `auth_instances`) is never one: an operator credential is
/// never verified on a data or plane route.
pub(crate) fn route_readers<'a>(
    opened: impl IntoIterator<Item = (&'a str, &'a [Box<str>])>,
    data_chain: &[String],
    admin_chain: &[String],
    explicit: &busbar_kernel::config::min3::RouteAuthInstances,
) -> Vec<Reader<'a>> {
    let named = |name: &str, list: &[String]| list.iter().any(|entry| entry == name);
    opened
        .into_iter()
        .filter(|(name, _)| {
            !named(name, admin_chain)
                || named(name, data_chain)
                || explicit
                    .values()
                    .any(|names| names.iter().any(|entry| &**entry == *name))
        })
        .map(|(name, cred_headers)| Reader { name, cred_headers })
        .collect()
}

/// The routes whose effective chain is not the data chain: by plane instance and route id, the
/// chain's instance names (`Some`), or `None` for a route that is not served.
pub(crate) type RouteNames = BTreeMap<String, BTreeMap<u32, Option<Vec<String>>>>;

/// §12.11 "Route credential header", as the engine owner ruled it (a configuration must boot: a
/// route no opened instance can judge is not mounted, fail closed; the boot refuses only an explicit
/// operator mistake). For each served plane route, first match wins:
/// 1. the operator's `<plane>.routes.<id>.auth_instances`: each name must be an opened auth instance
///    and, on a route that declares D_ROUTE_CRED_HEADER `h`, one whose image declares D_CRED_HEADER
///    `h`; anything else refuses the candidate naming the route;
/// 2. the route declares `h`: every opened instance whose image declares `h`, in opening order;
///    when none does, the route is **not served** (`None`): it is not mounted, and a request to it is
///    answered exactly as a request to no route is;
/// 3. otherwise the data chain (no entry).
///
/// An explicit entry for a route id the plane instance does not declare refuses the candidate.
/// Instances chosen by arm 2 never join the data chain.
pub(crate) fn plan_route_names<'a>(
    routes: impl IntoIterator<
        Item = (
            &'a str,
            &'a busbar_kernel::plane_driver::port_routes::Mounted,
        ),
    >,
    readers: &[Reader<'_>],
    explicit: &busbar_kernel::config::min3::RouteAuthInstances,
) -> Result<RouteNames, String> {
    let mut out = RouteNames::new();
    let mut declared = std::collections::BTreeSet::new();
    for (instance, route) in routes {
        declared.insert((instance, route.route));
        let header = route.cred_header.as_deref();
        let names = match explicit.get(&(Box::from(instance), route.route)) {
            Some(names) => {
                // An empty chain is the open relay, which only `auth.chain: []` configures; a
                // route's own list never opens a route.
                if names.is_empty() {
                    return Err(format!(
                        "{instance}.routes.{}.auth_instances is empty; name at least one configured auth instance",
                        route.route
                    ));
                }
                let mut chain = Vec::with_capacity(names.len());
                for name in names {
                    let reader = readers
                        .iter()
                        .find(|reader| reader.name == &**name)
                        .ok_or_else(|| {
                            format!(
                                "{instance}.routes.{}.auth_instances names '{name}', which is not a configured auth instance",
                                route.route
                            )
                        })?;
                    if let Some(header) = header.filter(|header| !reader.reads(header)) {
                        return Err(format!(
                            "{instance}.routes.{}.auth_instances names '{name}', which does not read the route's credential header '{header}'",
                            route.route
                        ));
                    }
                    chain.push(name.to_string());
                }
                Some(chain)
            }
            None => {
                let Some(header) = header else {
                    continue;
                };
                // A signed route's chain is its signature verifier: the built-in `keys` verifies
                // no sender's signature, so it never joins one by reading the header.
                let signed = super::min3_physical::is_signed_route(route);
                let chain: Vec<String> = readers
                    .iter()
                    .filter(|reader| reader.reads(header))
                    .filter(|reader| {
                        !(signed && reader.name == busbar_kernel::auth::native_chain::KEYS)
                    })
                    .map(|reader| reader.name.to_owned())
                    .collect();
                (!chain.is_empty()).then_some(chain)
            }
        };
        out.entry(instance.to_owned())
            .or_default()
            .insert(route.route, names);
    }
    if let Some((instance, route)) = explicit
        .keys()
        .find(|(instance, route)| !declared.contains(&(&**instance, *route)))
    {
        return Err(format!(
            "{instance}.routes.{route}: plane instance '{instance}' serves no route {route}"
        ));
    }
    Ok(out)
}

/// The one line logged, at boot and on every apply, for a route that is not served.
pub(crate) fn unserved_line(instance: &str, route: u32, header: &str) -> String {
    format!(
        "route '{instance}/{route}' is not served: no configured auth instance reads '{header}'"
    )
}

/// D6, security: a route whose plane states caller class CALLER_SIGNED (D_ROUTE_CALLER) is served only once
/// the operator's `<term>.routes.<id>.auth_instances` binds it. The loader hands such a route the principal
/// mask (its bound instances yield the principal), so without this rule a data-chain credential would admit
/// a caller to a route only a signed sender may reach. An unbound signed route is never mounted: the one
/// boot line, and a request to it is answered as a request to no route.
pub(crate) fn signed_unbound(
    caller: Option<u32>,
    instance: &str,
    route: u32,
    explicit: &busbar_kernel::config::min3::RouteAuthInstances,
) -> bool {
    caller == Some(busbar_plugin_abi::plane::CALLER_SIGNED)
        && !explicit
            .get(&(Box::from(instance), route))
            .is_some_and(|names| !names.is_empty())
}

/// DESIGN-REFINE R11 (money): a bound CALLER_SIGNED route is admitted exactly as its admission states; when it
/// states a money unit its unit is charged to the verdict principal's group, which comes from
/// `auth.role_bindings.<instance>`. A billed signed route whose bound instances do not each bind a role with a
/// `group` would admit a sender billed to nobody: it is not served.
pub(crate) fn signed_billed_ungrouped(
    caller: Option<u32>,
    billed: bool,
    bound: &[Box<str>],
    bindings: &busbar_kernel::config::RoleBindings,
) -> bool {
    caller == Some(busbar_plugin_abi::plane::CALLER_SIGNED)
        && billed
        && !bound.iter().all(|instance| {
            bindings
                .get(&**instance)
                .is_some_and(|roles| roles.values().any(|role| role.group.is_some()))
        })
}

/// The one line logged, at boot and on every apply, for a billed signed route whose verifier binds no group.
pub(crate) fn signed_ungrouped_line(instance: &str, route: u32, pattern: &str) -> String {
    format!(
        "route '{instance}/{route}' ({pattern}) is not served: it bills each signed delivery, and an auth \
         instance it is bound to has no `auth.role_bindings.<instance>` role with a `group` to charge"
    )
}

/// The one line logged, at boot and on every apply, for a signed route no configuration binds.
pub(crate) fn signed_unbound_line(instance: &str, route: u32, pattern: &str) -> String {
    format!(
        "route '{instance}/{route}' ({pattern}) is not served: no signature verifier is configured \
         for this route (a signed route is served only once `routes.{route}.auth_instances` in its \
         plane's section binds it to its auth instances)"
    )
}

/// The one line logged, at boot and on every apply, for a route no native path can admit.
pub(crate) fn unadmitted_line(instance: &str, route: u32, pattern: &str, why: &str) -> String {
    format!("route '{instance}/{route}' ({pattern}) is not served: {why}")
}

/// The effective chains of `served`'s routes against this candidate's opened auth instances, and the
/// routes not served (no instance reads their credential header, or no native path admits them),
/// each logged once here (boot and apply both assemble through this).
fn route_chains(
    app: &App,
    served: &Served,
    owners: &SlotOwners,
) -> Result<super::port_mount::RouteChains, String> {
    let config = app
        .config_projection
        .as_ref()
        .and_then(|value| value.downcast_ref::<super::door_steps::DoorConfig>())
        .ok_or("native listener has no actual root configuration projection")?;
    // AUTH-KEYS-AWS-CHAIN: the data chain's built-in `keys` is a reader too: it reads a core key
    // from its carriers (`authorization`, as a Bearer, unless the operator names others). A route
    // stating one of them as its credential header is judged by `keys` beside the instances that
    // read it, so `auth.chain: [keys, aws]` admits a Bearer key on the routes stating that header as 1.5.5 did.
    // Only where the operator named `keys` in the data chain: a chain without it never judges a
    // core token on any route.
    let key_carriers: Vec<Box<str>> = owners.auth.key_carriers().names().map(Box::from).collect();
    let keys = config
        .data_chain
        .iter()
        .any(|name| name == busbar_kernel::auth::native_chain::KEYS)
        .then_some((
            busbar_kernel::auth::native_chain::KEYS,
            key_carriers.as_slice(),
        ));
    let readers = route_readers(
        keys.into_iter().chain(
            owners
                .auth
                .in_opened_order()
                .map(|(name, instance)| (name, instance.opened.port.cred_headers())),
        ),
        &config.data_chain,
        &app.admin_chain,
        &config.route_auth_instances,
    );
    let names = plan_route_names(
        served
            .ports
            .iter()
            .flat_map(|seat| served_routes(seat).map(move |route| (seat.instance.as_str(), route))),
        &readers,
        &config.route_auth_instances,
    )?;
    let mut chains = super::port_mount::RouteChains::new();
    for seat in &served.ports {
        let routes = names.get(&seat.instance);
        for route in served_routes(seat) {
            // `Some(Some(names))`: the route's own chain; `Some(None)`: no instance reads its
            // credential header; `None`: it runs the data chain.
            let own = routes.and_then(|routes| routes.get(&route.route));
            // Each route not served is not mounted, with one line saying why; the first reason
            // that applies is the one logged.
            // A route that admits a ticket alone never runs its chain (core's ticket verifier
            // judges it), so no instance reading its credential header is not a reason to leave
            // it unmounted; its admission below still decides.
            let ticket_alone = {
                use busbar_kernel::auth::route_record::Who;
                route.record.who.has(Who::TICKET) && !route.record.who.has(Who::PRINCIPAL)
            };
            let caller = seat.driver.port().route_caller(route.route);
            let unserved = if signed_unbound(
                caller,
                &seat.instance,
                route.route,
                &config.route_auth_instances,
            ) {
                Some(signed_unbound_line(
                    &seat.instance,
                    route.route,
                    &route.pattern,
                ))
            } else if signed_billed_ungrouped(
                caller,
                route.record.money == busbar_kernel::auth::route_record::Money::Unit,
                config
                    .route_auth_instances
                    .get(&(Box::from(seat.instance.as_str()), route.route))
                    .map_or(&[][..], Vec::as_slice),
                &app.role_bindings,
            ) {
                Some(signed_ungrouped_line(
                    &seat.instance,
                    route.route,
                    &route.pattern,
                ))
            } else if matches!(own, Some(None)) && !ticket_alone {
                let header = route.cred_header.as_deref().unwrap_or_default();
                Some(unserved_line(&seat.instance, route.route, header))
            } else if super::min3_physical::is_signed_route(route) {
                // A signed route is the signed class's, never the data path's: it is mounted
                // exactly where its whole path exists (its own chain covers and bounds the body).
                signed_admits(app, seat, route, own, owners)
                    .err()
                    .map(|why| unadmitted_line(&seat.instance, route.route, &route.pattern, why))
            } else if let Err(why) = if route.flags & busbar_plugin_abi::plane::ROUTE_UPGRADE != 0 {
                // Nothing is served without its admission.
                NativeUpgradeRoute::admits(app, seat, route)
            } else {
                // A chain of `anonymous` alone never answers 401: the route's challenge is never
                // written, so it does not decide the mount (no-auth serves every plane alike).
                let names: &[String] = match own {
                    Some(Some(names)) => names,
                    _ => &config.data_chain,
                };
                let open_chain = !names.is_empty()
                    && names
                        .iter()
                        .all(|name| name == busbar_kernel::auth::native_chain::ANONYMOUS);
                NativeDataRoute::admits(app, seat, route, open_chain)
            } {
                Some(unadmitted_line(
                    &seat.instance,
                    route.route,
                    &route.pattern,
                    why,
                ))
            } else {
                // With `auth.chain: [anonymous]` (the operator's open relay) a route that runs the data
                // chain is served as the anonymous principal, through admission like any other
                // (the built-in chain member `anonymous`: `NativeChain::data_admitting_anonymous`). A
                // route that keeps state per caller is no exception: auth is plane-agnostic, and the
                // anonymous caller's state is keyed by its session's handle (`port_intents::handle_scope`).
                None
            };
            let chain = match (unserved, own) {
                (Some(line), _) => {
                    tracing::warn!("{line}");
                    None
                }
                (None, Some(Some(names))) => Some(super::port_mount::OwnChain {
                    entries: chain_points(owners, names)?,
                    built_in: names
                        .iter()
                        .filter(|name| busbar_kernel::auth::native_chain::BuiltIn::is(name))
                        .cloned()
                        .collect(),
                }),
                (None, _) => continue,
            };
            chains
                .entry(seat.instance.clone())
                .or_default()
                .insert(route.route, chain);
        }
    }
    Ok(chains)
}

/// Whether a signed route's whole path exists under this candidate; `Err`: why it is not mounted.
/// Its signature verifier is its own chain (`own`: the opened instances that read its signature
/// header, or the operator's `auth_instances` for it) and never the data chain: a signed route
/// with no chain of its own has no verifier. Every member must cover the body and state its
/// bound (`D_BODY_MAX`), none may be a built-in member, no hook may be bound, and the operator's
/// class must be the route's own (`NativeSignedRoute::admits`, the same judgement its binding
/// makes again in `assemble_slot`).
fn signed_admits(
    app: &App,
    seat: &busbar_kernel::plane_driver::port::PortSeat,
    route: &busbar_kernel::plane_driver::port_routes::Mounted,
    own: Option<&Option<Vec<String>>>,
    owners: &SlotOwners,
) -> Result<(), &'static str> {
    use busbar_kernel::auth::native_signed_route::{NativeSignedRoute, SignedUnmounted};
    let members = match own {
        Some(Some(names)) => Some(
            super::min3_physical::signed_members(&owners.auth, names)
                .map_err(SignedUnmounted::reason)?,
        ),
        Some(None) | None => None,
    };
    NativeSignedRoute::admits(
        seat,
        route,
        members.as_deref(),
        super::min3_physical::signed_body_cap(app),
    )
    .map(|_bound| ())
    .map_err(SignedUnmounted::reason)
}

/// The chain entries of `names`, each an opened native auth instance that can verify. The chain's
/// built-in members (`anonymous`, `keys`) name no opened instance and are not entries.
fn chain_points(owners: &SlotOwners, names: &[String]) -> Result<Vec<ChainAuth>, String> {
    names
        .iter()
        .filter(|name| !busbar_kernel::auth::native_chain::BuiltIn::is(name))
        .map(|name| {
            let instance = owners
                .auth
                .get(name)
                .ok_or_else(|| format!("{name}: data chain has no actual opened native auth"))?;
            if instance.opened.methods
                & (busbar_plugin_abi::auth::M_VERIFY | busbar_plugin_abi::auth::M_VERIFY_IO)
                == 0
            {
                return Err(format!("{name}: native data auth cannot verify"));
            }
            let points =
                if instance.opened.port.facts() & busbar_plugin_abi::auth::FB_NEEDS_BODY != 0 {
                    AuthPoints::HEAD_BODY
                } else {
                    AuthPoints::HEAD
                };
            Ok((name.clone(), points))
        })
        .collect()
}

#[cfg(test)]
#[path = "tests/min3_listener_plan.rs"]
mod tests;
