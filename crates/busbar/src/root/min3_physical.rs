// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Candidate-only assembly of physical listener tokens and their actual native DATA owners.
//! S9 publishes the resulting slot map with the same App and supplies the canonical resolver.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::route::{method_bit, METHOD_HEAD, PATH_EXACT, PATH_PATTERN};
use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_kernel::auth::native_chain::NativeChain;
use busbar_kernel::auth::native_data::{DataRouteOwners, NativeDataRoute};
use busbar_kernel::auth::native_signed_route::{NativeSignedRoute, SignedUnmounted};
use busbar_kernel::auth::native_upgrade::NativeUpgradeRoute;
use busbar_kernel::door::UnitKeyMint;
use busbar_kernel::guest::{Claimant, GuestList, Line, LineAuth};
use busbar_kernel::inbound::native::{PhysicalPlan, RequestBinding, RouteBinding, RouteTarget};
use busbar_kernel::plane_driver::port::{PortDriver, PortSeat};
use busbar_kernel::plane_driver::port_egress::Targets;
use busbar_kernel::plane_driver::port_routes::Mounted;
use busbar_kernel::plugin_routes::{PluginRouteTable, RouteDescriptor, RouteKind};
use busbar_kernel::resource_admission::ResourceInventory;
use busbar_kernel::router::PreparedListener;
use busbar_kernel::state::App;
use busbar_kernel::upstreams::Upstreams;
use busbar_ports::plane::PlaneIn;
use busbar_ports::transport::TransportPort;

use super::min3_auth::AuthSet;
use super::min3_boot::transports::ServedTransport;
use super::serve::DataMounts;

/// These are the configured sources already used by this candidate's actual seat egress.
#[derive(Clone)]
pub(crate) struct InventoryInputs {
    pub(crate) upstreams: Arc<dyn Upstreams>,
    pub(crate) targets: Targets,
    pub(crate) byte_limit: usize,
}

pub(crate) type Inventories = BTreeMap<(String, u32), Arc<ResourceInventory>>;
pub(crate) type NativeSlots = BTreeMap<String, Arc<NativeSlot>>;

/// Read the opened plane's pure configuration inventory for an actual declared route. The
/// empty identity is the inventory operation's ABI input, never a request authorization.
pub(crate) fn build_inventory(
    driver: &PortDriver,
    route: &Mounted,
    epoch: u64,
    inputs: &InventoryInputs,
) -> Result<Arc<ResourceInventory>, String> {
    if inputs.byte_limit == 0
        || route.resource_kinds.is_empty()
        || !driver
            .routes()
            .data
            .iter()
            .any(|declared| declared == route)
    {
        return Err(
            "native inventory requires an actual resource route and finite output limit".into(),
        );
    }
    let request = PlaneIn {
        route: route.route,
        flags: 0,
        auth: 0,
        method: "",
        path: "",
        query: "",
        headers: &[],
        identity: &[],
        request_id: 0,
        carrier: 0,
        work: "",
        ticket_record: &[],
    };
    let wire = driver
        .port()
        .resource_facts(
            busbar_plugin_sdk::plane::RESOURCE_INVENTORY,
            &request,
            &[],
            inputs.byte_limit,
        )
        .map_err(|_| "native plane inventory was refused".to_string())?;
    if wire.len() > inputs.byte_limit {
        return Err("native plane inventory exceeded its configured output limit".into());
    }
    ResourceInventory::from_wire(
        driver.caller(),
        epoch,
        route.resource_kinds.to_vec(),
        &wire,
        Arc::clone(&inputs.upstreams),
        Arc::clone(&inputs.targets),
        inputs.byte_limit,
    )
    .map_err(|_| "native plane inventory does not match configured registration targets".into())
}

/// Build once per complete candidate; listener slots share these same inventory Arcs.
pub(crate) fn build_inventories(
    seats: &[PortSeat],
    epoch: u64,
    inputs: &BTreeMap<String, InventoryInputs>,
) -> Result<Inventories, String> {
    let mut inventories = BTreeMap::new();
    for seat in seats {
        if !seat
            .driver
            .routes()
            .data
            .iter()
            .any(|route| !route.resource_kinds.is_empty())
        {
            continue;
        }
        let source = inputs.get(&seat.instance).ok_or_else(|| {
            format!(
                "{}: native inventory has no configured sources",
                seat.instance
            )
        })?;
        for route in &seat.driver.routes().data {
            if route.resource_kinds.is_empty() {
                continue;
            }
            let inventory = build_inventory(&seat.driver, route, epoch, source)?;
            if inventories
                .insert((seat.instance.clone(), route.route), inventory)
                .is_some()
            {
                return Err("native inventory has duplicate instance/route ownership".into());
            }
        }
    }
    Ok(inventories)
}

/// Owned inputs from one complete candidate. `epoch` is S9's actual reserved publication
/// epoch; callers must not derive it from config_version, process generation, or current+1.
pub(crate) struct SlotOwners {
    pub(crate) auth: Arc<AuthSet>,
    pub(crate) epoch: u64,
    pub(crate) inventories: Arc<Inventories>,
    pub(crate) keys: Arc<UnitKeyMint>,
    pub(crate) core: Arc<[(String, RouteMethod, RouteAuth)]>,
}

/// One same-slot prepared dispatcher and its exact route tokens. No Arc<App> is retained,
/// so publishing this owner inside App cannot create an App/listener ownership cycle.
pub(crate) struct NativeSlot {
    slot: Box<str>,
    prepared: Arc<PreparedListener>,
    data: Vec<(Arc<RouteBinding>, Arc<NativeDataRoute>)>,
    /// The ROUTE_UPGRADE routes (§12.27), each with its auth completion.
    upgrades: Vec<(Arc<RouteBinding>, Arc<NativeUpgradeRoute>)>,
    /// The signed routes, each with its completion: the route's own chain as its signature verifier,
    /// under the body bound that chain's instances state. A signed route has no data completion.
    signed: Vec<(Arc<RouteBinding>, Arc<NativeSignedRoute>)>,
    /// The candidate's admitted instance declaring an upgrade word (D_UPGRADE_WORD), the only carrier an
    /// upgrade route can be handed to. `None`: every authorized upgrade request is answered 501.
    upgrade_carrier: Option<ServedTransport>,
    /// The candidate's data chain: what judges a request no route matched, and a core keyed route.
    data_chain: Option<Arc<NativeChain>>,
    /// The lines a head no line matched is judged against (`methods_at`): every plane line and
    /// every open or keyed core line. An operator line is never listed (its surface is judged at
    /// the admin door alone; a plane's ROUTE_ADMIN routes are mounted on the admin router, never on
    /// a data line, `port_routes::plan`).
    known: Vec<Arc<RouteBinding>>,
    /// The audiences of the seats that hold caller connections: what a visit to core's `/auth/connect` is admitted on besides a key bound to none.
    connect_audiences: Vec<Box<str>>,
}
impl std::fmt::Debug for NativeSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeSlot")
            .field("slot", &self.slot)
            .field("data_routes", &self.data.len())
            .finish_non_exhaustive()
    }
}
impl NativeSlot {
    /// The configured data chain of this slot's candidate ([`slot_data_chain`]); `None` on the
    /// operator slot only: a data slot with no chain is refused at boot.
    pub(crate) fn data_chain(&self) -> Option<Arc<NativeChain>> {
        self.data_chain.clone()
    }

    /// The audiences a visit to core's `/auth/connect` may be bound to ([`busbar_kernel::connections::ConnectSeats::audiences`]).
    pub(crate) fn connect_audiences(&self) -> &[Box<str>] {
        &self.connect_audiences
    }

    /// The methods `request`'s path accepts here, when its head missed every line by its method
    /// alone (1.5.5: a verified `POST /healthz` is 405): the lines whose path and fields hold, as
    /// the plan matches them, name methods and the request's own is none of them. `None`: an
    /// unknown path, a path not in its normal spelling, or a core route the request's generation's
    /// issuer serves nothing at (bound as no route, as the plan binds its right method).
    pub(crate) fn methods_at(&self, request: &RequestBinding) -> Option<u32> {
        let (head, issuer) = (request.head(), request.app().issuer());
        let fields: Vec<(&str, &[u8])> = head.fields.iter().collect();
        let mut allow = 0;
        for known in &self.known {
            let route = &known.line().route;
            let core = matches!(known.target(), RouteTarget::Core(_));
            if route.view().path_and_fields_match(&head.target, &fields)
                && !(core && busbar_kernel::issuer::seam::no_route(issuer, &route.path))
            {
                allow |= route.methods;
            }
        }
        let normal = busbar_kernel::guest::normal_path(&head.target);
        (normal && allow != 0 && allow & method_bit(&head.method) == 0).then_some(allow)
    }

    pub(crate) fn slot(&self) -> &str {
        &self.slot
    }
    pub(crate) fn prepared(&self) -> &Arc<PreparedListener> {
        &self.prepared
    }
    pub(crate) fn data_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Arc<NativeDataRoute>, String> {
        if !Arc::ptr_eq(binding.prepared(), &self.prepared) {
            return Err("native request belongs to another prepared listener".into());
        }
        self.data
            .iter()
            .find(|(route, _)| Arc::ptr_eq(route, binding.route()))
            .map(|(_, data)| Arc::clone(data))
            .ok_or_else(|| "native request has no DATA completion for its actual route".into())
    }
    pub(crate) fn upgrade_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Arc<NativeUpgradeRoute>, String> {
        if !Arc::ptr_eq(binding.prepared(), &self.prepared) {
            return Err("native request belongs to another prepared listener".into());
        }
        self.upgrades
            .iter()
            .find(|(route, _)| Arc::ptr_eq(route, binding.route()))
            .map(|(_, upgrade)| Arc::clone(upgrade))
            .ok_or_else(|| "native request has no upgrade completion for its actual route".into())
    }
    pub(crate) fn upgrade_carrier(&self) -> Option<&ServedTransport> {
        self.upgrade_carrier.as_ref()
    }
    /// The signed-ingress completion of this request's route; `Err` when its route is not a
    /// signed route of this slot. A signed route is served through this and nothing else.
    pub(crate) fn signed_for(
        &self,
        binding: &RequestBinding,
    ) -> Result<Arc<NativeSignedRoute>, String> {
        if !Arc::ptr_eq(binding.prepared(), &self.prepared) {
            return Err("native request belongs to another prepared listener".into());
        }
        self.signed
            .iter()
            .find(|(route, _)| Arc::ptr_eq(route, binding.route()))
            .map(|(_, signed)| Arc::clone(signed))
            .ok_or_else(|| "native request has no signed completion for its actual route".into())
    }
}

/// Whether a route token is a ROUTE_UPGRADE route of its plane (§8.6: the flag stands alone).
pub(crate) fn is_upgrade(binding: &RouteBinding) -> bool {
    matches!(binding.target(), RouteTarget::Plane(target)
        if target.mounted().flags == busbar_plugin_sdk::plane::ROUTE_UPGRADE)
}

/// The data chain a data slot judges an unmatched path and a core keyed route (`/stats`) with.
/// `names` is the configured `auth.chain`.
///
/// The chain is the CONFIGURED one whether or not the slot mounts a plane route, as v1.5.5 judged
/// every non-exempt data path (`inbound-coverage.tsv` E05, E11, R02): a caller the chain verifies
/// is served `/stats` and told 404 or 405 on an unmatched path; a caller with no credential, or
/// with an operator's (never read on a data path), receives the one unverified answer. Never more
/// open than v1.5.5: an empty chain is never an open slot, whatever the slot mounts (`data_chain`
/// refuses it, `EMPTY_CHAIN_REFUSED`); a configured chain that cannot be built refuses the candidate.
fn slot_data_chain<C>(
    names: &[Box<str>],
    build: impl FnOnce(&[Box<str>]) -> Result<C, String>,
) -> Result<Arc<C>, String> {
    build(names).map(Arc::new)
}

/// Whether a declared route's record admits a signed sender (`Admission::SignedIngress`): the
/// class served by a [`NativeSignedRoute`], never by a data completion.
pub(crate) fn is_signed_route(route: &Mounted) -> bool {
    busbar_kernel::auth::admission_table::admission_of(&route.record)
        == busbar_kernel::auth::admission_table::Admission::SignedIngress
}

/// What each named member of a signed route's chain declares about the body: its describe facts
/// and its `D_BODY_MAX`, in chain order. The route's coverage is judged from exactly these
/// (`NativeSignedRoute::offered`). A built-in member (`anonymous`, `keys`) verifies no sender's
/// signature, and a name with no opened instance verifies nothing.
pub(crate) fn signed_members<S: AsRef<str>>(
    auth: &AuthSet,
    names: &[S],
) -> Result<Vec<(u64, Option<u64>)>, SignedUnmounted> {
    names
        .iter()
        .map(|name| {
            let name = name.as_ref();
            if busbar_kernel::auth::native_chain::BuiltIn::is(name) {
                return Err(SignedUnmounted::BuiltIn);
            }
            let instance = auth.get(name).ok_or(SignedUnmounted::Coverage(
                busbar_kernel::auth::native_signed::NotCovered::NoVerifier,
            ))?;
            let port = &instance.opened.port;
            Ok((port.facts(), port.body_max()))
        })
        .collect()
}

/// The listener's own body cap, as a signed route's bound is held under it. With no resolved
/// limits the listener's configured cap still bounds what is read; the route's bound is then its
/// verifier's alone.
pub(crate) fn signed_body_cap(app: &App) -> u64 {
    app.limits.as_ref().map_or(u64::MAX, |limits| {
        u64::try_from(limits.request_body_max_bytes).unwrap_or(u64::MAX)
    })
}

fn declared_core_auth(
    line: &Line,
    core: &[(String, RouteMethod, RouteAuth)],
) -> Result<RouteAuth, String> {
    if !matches!(line.claimant, Claimant::Clean(_))
        || line.upgrade.is_some()
        || !line.route.fields.is_empty()
        || line.route.path_form
            != if line.route.path.contains('{') {
                PATH_PATTERN
            } else {
                PATH_EXACT
            }
    {
        return Err("native core line does not match an actual core route declaration".into());
    }
    let mut methods = 0;
    let mut auth = None;
    for (path, method, class) in core {
        if path != &line.route.path {
            continue;
        }
        let bit = core_method_mask(*method) & line.route.methods;
        if bit == 0 {
            continue;
        }
        if methods & bit != 0 || auth.is_some_and(|old| old != *class) {
            return Err("native core declaration has ambiguous methods or authorization".into());
        }
        methods |= bit;
        auth = Some(*class);
    }
    if methods != line.route.methods || methods == 0 {
        return Err("native core declaration does not cover the full physical line".into());
    }
    // A keyed core route (`/stats`, a plugin's keyed route) is the one core line the data chain
    // gates: its completion is `listener_native_corekey`. Every other class's line is open.
    match (auth, &line.auth) {
        (Some(class @ (RouteAuth::None | RouteAuth::Admin)), LineAuth::None)
        | (Some(class @ RouteAuth::Key), LineAuth::Chain(..)) => Ok(class),
        _ => Err("native core line does not match an actual core route declaration".into()),
    }
}

/// Whether an export route is public: one its instance's scrape sink declares as a well-known
/// exposition path. Every other export route is confined to its declarer's own namespace
/// (`/exports/<owner>/*`, refused at table build otherwise), so a route outside that namespace was
/// declared public; a route inside it is the instance's own and is never public (fail closed).
pub(crate) fn is_public_export(route: &RouteDescriptor<'_>) -> bool {
    let own = format!("/exports/{}", route.owner);
    route.kind == RouteKind::Export
        && route.path != own
        && !route
            .path
            .strip_prefix(own.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The export kind's routes the data listener serves: every public route an export instance
/// declares that is not an operator route.
fn data_exports(app: &App) -> Vec<RouteDescriptor<'_>> {
    app.plugin_routes
        .descriptors()
        .into_iter()
        .filter(|route| route.auth != RouteAuth::Admin && is_public_export(route))
        .collect()
}

/// [`data_exports`] as core lines. Core authenticates first: whatever the route declared, on the
/// data listener it is a keyed core route, so the configured data chain verifies its caller before
/// the sink is called (`listener_native_corekey`), and its handler resolves the sink from the route
/// table of the App the request arrived under.
pub(crate) fn data_export_lines(app: &App) -> Vec<(String, RouteMethod, RouteAuth)> {
    data_exports(app)
        .into_iter()
        .map(|route| (route.path.to_owned(), route.method, RouteAuth::Key))
        .collect()
}

/// The plugin route table the data slot mounts: exactly [`data_exports`], selected from the
/// candidate's table as a listener's routes are selected (`for_listener`: each route as the need
/// of its declaring instance), so no other plugin route is mounted on the data router.
fn data_export_table(app: &App) -> Result<PluginRouteTable, String> {
    let lines = data_exports(app)
        .into_iter()
        .zip(0u32..)
        .map(|(route, rung)| Line {
            route: busbar_kernel::guest::Route {
                methods: method_bit(route.method.as_str()),
                path_form: if route.path.contains('{') {
                    PATH_PATTERN
                } else {
                    PATH_EXACT
                },
                path: route.path.to_owned(),
                fields: Vec::new(),
                rung,
            },
            claimant: Claimant::Need(route.source_instance.to_owned(), rung),
            auth: LineAuth::None,
            upgrade: None,
            offered: busbar_contract::route::AuthPoints::EMPTY,
        })
        .collect();
    let needs = GuestList::seal(lines)
        .map_err(|_| "native export routes cannot share the data listener".to_string())?;
    Ok(app.plugin_routes.for_listener(&needs))
}

fn core_method_mask(method: RouteMethod) -> u32 {
    // CoreRouter and axum resolve HEAD onto GET. Keep that actual public/admin behavior.
    method_bit(method.as_str())
        | if method == RouteMethod::Get {
            METHOD_HEAD
        } else {
            0
        }
}

/// Assemble only after the actual DataMounts and candidate inventories exist. Every sealed
/// guest must have a supported complete class; unsupported guests refuse the whole candidate.
pub(crate) fn assemble_slot(
    app: &App,
    slot: &str,
    transport: Arc<dyn TransportPort>,
    guests: GuestList,
    mounts: DataMounts,
    owners: &SlotOwners,
    upgrade_carrier: Option<ServedTransport>,
) -> Result<Arc<NativeSlot>, String> {
    let DataMounts {
        data: dispatch,
        routes,
        refusals,
        refuse_by_path,
        chains,
        core_mounts,
    } = mounts;
    let plugins = data_export_table(app)?;
    let prepared = PreparedListener::new(
        app,
        &plugins,
        routes,
        refusals,
        refuse_by_path,
        slot == "listen",
    )?
    .with_data(dispatch.clone())
    .with_dispatch_layer(super::listener::deferred_dispatch_layer);
    let prepared = if slot == "listen" {
        match dispatch.served.native.as_ref() {
            Some(native) => prepared.with_core_routes(|routes| {
                super::connect_mount::mount_routes(
                    super::provisioning::mount_routes(routes, &native.provisioning),
                    &native.connects,
                )
            }),
            None => prepared,
        }
    } else {
        prepared
    };
    // CORE-SERVE-PRM: the protected-resource metadata of every seat bound to a resource under its
    // public URL, as `min3_listener_plan::core_lines` declares it. Core's issuer is named for a
    // resource one of whose credential routes is bound under a chain naming `keys`.
    let issuer = super::resource_metadata_mount::issuer(app.public_url.as_deref());
    let prepared = prepared.with_core_routes(|routes| {
        super::resource_metadata_mount::mount_routes(
            routes,
            &dispatch.served.ports,
            &|seat, route| {
                chains
                    .get(&(seat.instance.clone(), route))
                    .is_some_and(|names| {
                        names
                            .iter()
                            .any(|name| name == busbar_kernel::auth::native_chain::KEYS)
                    })
            },
            issuer.as_deref(),
        )
    });
    // The routes served beside core's own, mounted as its own are: their lines are sealed above.
    let prepared = prepared.with_core_routes(|routes| {
        core_mounts
            .into_iter()
            .fold(routes, |routes, (path, method, auth, handler)| {
                routes.route(path, method, auth, handler)
            })
    });
    let mut actual_core: Vec<_> = prepared
        .core_lines()
        .map(|(path, method, auth)| (path.to_owned(), method, auth))
        .collect();
    // The export routes the prepared router mounted are keyed core lines ([`data_export_lines`]).
    actual_core.extend(
        plugins
            .descriptors()
            .into_iter()
            .map(|route| (route.path.to_owned(), route.method, RouteAuth::Key)),
    );
    let seats = &dispatch.served.ports;
    let mut bindings = Vec::with_capacity(guests.lines().len());
    for line in guests.lines() {
        if line.upgrade.is_some() {
            return Err("native physical upgrade completion is unavailable".into());
        }
        let binding = match &line.claimant {
            Claimant::Plane(instance) => {
                let mut matching = seats.iter().filter(|seat| &seat.instance == instance);
                let seat = matching
                    .next()
                    .ok_or_else(|| format!("{instance}: no actual native plane seat"))?;
                if matching.next().is_some() {
                    return Err("native plane seat ownership is ambiguous".into());
                }
                let routes = seat.driver.routes();
                let route = routes
                    .data
                    .iter()
                    .chain(&routes.upgrade)
                    .find(|route| route.route == line.route.rung)
                    .ok_or_else(|| {
                        format!("{instance}: physical line has no actual native route")
                    })?;
                // Every plane line is bound under the chain its data mounts resolved for it,
                // built-in members included (a guest line's chain names opened instances only).
                let names = chains
                    .get(&(instance.clone(), line.route.rung))
                    .ok_or("native plane route has no resolved native auth chain")?;
                RouteBinding::plane(
                    line.clone(),
                    seat.driver.caller().clone(),
                    route.clone(),
                    names
                        .iter()
                        .map(|name| name.clone().into_boxed_str())
                        .collect(),
                )
            }
            Claimant::Clean(_) => {
                let actual = declared_core_auth(line, &actual_core)?;
                if declared_core_auth(line, &owners.core)? != actual {
                    return Err(
                        "candidate core policy disagrees with its actual mounted handler".into(),
                    );
                }
                RouteBinding::core(line.clone(), actual)
            }
            Claimant::Need(_, _) => {
                return Err("native inbound Need route has no complete physical producer".into());
            }
        }
        .map_err(|_| "native physical line does not match its actual route owner".to_string())?;
        bindings.push(binding);
    }
    // A head no line matches is answered as an unauthenticated request is, never by closing the
    // connection: a caller that has not authenticated cannot tell a missing route from a gated one.
    let plan = PhysicalPlan::new(slot.into(), transport, guests, bindings)
        .map_err(|_| "native physical plan does not cover the complete slot".to_string())?
        .with_unrouted();
    let mut data = Vec::new();
    let mut upgrades = Vec::new();
    let mut signed = Vec::new();
    for binding in plan.routes() {
        let RouteTarget::Plane(target) = binding.target() else {
            continue;
        };
        let seat = seats
            .iter()
            .find(|seat| seat.driver.caller().same_incarnation(target.caller()))
            .ok_or_else(|| "native physical route lost its plane incarnation".to_string())?;
        if is_signed_route(target.mounted()) {
            // A signed route's completion is its own: the chain named for it (the readers of its
            // signature header) is its signature verifier, under the bound those instances state.
            // It gets no data completion: its sender earns no key and opens no unit. The plan
            // mounted the route only where this binding succeeds (`route_chains`).
            let names = target.auth_instances();
            let members = signed_members(&owners.auth, names)
                .map_err(|why| format!("native signed route is not served: {}", why.reason()))?;
            let chain = owners.auth.data_chain(owners.epoch, names)?;
            let route = NativeSignedRoute::bind(
                seat,
                Arc::clone(binding),
                Arc::new(chain),
                &members,
                signed_body_cap(app),
            )
            .map_err(|why| format!("native signed route is not served: {}", why.reason()))?;
            signed.push((Arc::clone(binding), route));
            continue;
        }
        if is_upgrade(binding) {
            // §12.27: the upgrade completion is kept for a build that binds no data admission for
            // the route. The route is ALSO bound as a data route below (owner decision 18): an
            // upgrade request is admitted, given its unit and its money, by the data admission.
            let chain = owners
                .auth
                .data_chain(owners.epoch, target.auth_instances())?;
            let upgrade = NativeUpgradeRoute::bind(app, seat, Arc::clone(binding), Arc::new(chain))
                .map_err(|_| {
                    "native upgrade route class or actual candidate owners are unsupported"
                        .to_string()
                })?;
            upgrades.push((Arc::clone(binding), upgrade));
        }
        let generation = dispatch
            .generation
            .as_ref()
            .ok_or_else(|| "native DATA route has no actual serving generation".to_string())?;
        // A route that declares resource kinds selects from its configured inventory; a route
        // that declares none is admitted through its plane's `request` and has none.
        let inventory = if target.mounted().resource_kinds.is_empty() {
            None
        } else {
            Some(Arc::clone(
                owners
                    .inventories
                    .get(&(seat.instance.clone(), target.mounted().route))
                    .ok_or_else(|| {
                        "native DATA route has no actual configured inventory".to_string()
                    })?,
            ))
        };
        let chain = owners
            .auth
            .data_chain(owners.epoch, target.auth_instances())?;
        // A listing other planes declare too is sealed on this one line and lists, per declarer,
        // the members of that declarer's walk kind: a key granted any declarer's kind passes the
        // kind judgement here; a key granted none of them is refused 403. A declarer that cannot
        // be found adds no kind (it can only refuse more, never admit more).
        let listing_kinds: Arc<[Box<str>]> = dispatch
            .listings
            .sealed_on(&seat.instance, target.mounted().route)
            .map(|shared| {
                shared
                    .declarers
                    .iter()
                    .skip(1)
                    .filter_map(|(instance, route)| {
                        seats
                            .iter()
                            .find(|other| &other.instance == instance)?
                            .driver
                            .routes()
                            .data
                            .iter()
                            .find(|mounted| mounted.route == *route)?
                            .record
                            .scope
                            .walk
                            .clone()
                    })
                    .collect()
            })
            .unwrap_or_default();
        let native = NativeDataRoute::bind(
            app,
            seat,
            Arc::clone(binding),
            DataRouteOwners {
                generation: Arc::clone(generation),
                inventory,
                chain: Arc::new(chain),
                keys: Arc::clone(&owners.keys),
                routes: Arc::clone(&seat.request_routes),
                listing_kinds,
            },
        )
        .map_err(|_| {
            "native DATA route class or actual candidate owners are unsupported".to_string()
        })?;
        data.push((Arc::clone(binding), native));
    }
    let config = app
        .config_projection
        .as_ref()
        .and_then(|value| value.downcast_ref::<super::door_steps::DoorConfig>())
        .ok_or("native listener has no actual root configuration projection")?;
    let data_names: Vec<Box<str>> = config
        .data_chain
        .iter()
        .map(|name| name.as_str().into())
        .collect();
    let data_chain = slot_data_chain(&data_names, |names| {
        owners.auth.data_chain(owners.epoch, names)
    })?;
    let data_chain = Some(data_chain);
    let known = plan
        .routes()
        .iter()
        .filter(|binding| {
            matches!(
                binding.target(),
                RouteTarget::Plane(_) | RouteTarget::Core(RouteAuth::None | RouteAuth::Key)
            )
        })
        .cloned()
        .collect();
    let prepared = prepared
        .with_physical(plan)
        .map_err(|_| "native physical plan was already attached".to_string())?;
    let connect_audiences = match dispatch.served.native.as_ref() {
        Some(native) if slot == "listen" => {
            native.connects.audiences().map(Box::<str>::from).collect()
        }
        _ => Vec::new(),
    };
    Ok(Arc::new(NativeSlot {
        slot: slot.into(),
        prepared: Arc::new(prepared),
        data,
        upgrades,
        signed,
        upgrade_carrier,
        data_chain,
        known,
        connect_audiences,
    }))
}

/// The dedicated operator slot is built from the existing real admin mount and its own
/// declaration table. A data router or caller-supplied route list cannot stand in for it.
pub(crate) fn assemble_admin_slot(
    app: &App,
    slot: &str,
    transport: Arc<dyn TransportPort>,
) -> Result<Arc<NativeSlot>, String> {
    if app.native_admin.is_none() {
        return Err("operator slot has no actual native admin authority".into());
    }
    let declared = app.plugin_routes.descriptors();
    if declared
        .iter()
        .any(|route| route.auth == RouteAuth::Admin && route.kind != RouteKind::Export)
    {
        return Err("native plugin admin Need routes have no complete physical producer".into());
    }
    let prepared = PreparedListener::new_admin(app)?
        .with_dispatch_layer(super::units_admin::live::admin_dispatch_layer);
    let core: Vec<_> = prepared
        .core_lines()
        .map(|(path, method, auth)| (path.to_owned(), method, auth, "core/admin".to_owned()))
        .collect();
    if !core.iter().any(|(_, _, auth, _)| *auth == RouteAuth::Admin) {
        return Err("operator slot has no actual mounted admin handlers".into());
    }
    // An export instance's operator routes, as the prepared router mounted them: an operator core
    // route each, claimed by its instance and judged by the admin chain. A path core serves itself
    // on this listener (`/metrics`, `/metrics/hooks`) stays core's: the plugin route is not mounted.
    let exports: Vec<_> = declared
        .iter()
        .filter(|route| {
            route.kind == RouteKind::Export
                && route.auth == RouteAuth::Admin
                && !core.iter().any(|(path, _, _, _)| path == route.path)
        })
        .map(|route| {
            (
                route.path.to_owned(),
                route.method,
                RouteAuth::Admin,
                format!("export/{}", route.source_instance),
            )
        })
        .collect();
    let mut lines = Vec::with_capacity(core.len() + exports.len());
    let mut bindings = Vec::with_capacity(core.len() + exports.len());
    for (at, (path, method, auth, claimant)) in core.into_iter().chain(exports).enumerate() {
        if auth == RouteAuth::Key {
            return Err("operator core key route has no completed native class producer".into());
        }
        let line = Line {
            route: busbar_kernel::guest::Route {
                methods: core_method_mask(method),
                path_form: if path.contains('{') {
                    PATH_PATTERN
                } else {
                    PATH_EXACT
                },
                path,
                fields: Vec::new(),
                rung: u32::try_from(at).map_err(|_| "too many operator routes")?,
            },
            claimant: Claimant::Clean(claimant),
            auth: LineAuth::None,
            upgrade: None,
            offered: busbar_contract::route::AuthPoints::EMPTY,
        };
        bindings.push(
            RouteBinding::core(line.clone(), auth)
                .map_err(|_| "operator route does not match its actual declaration")?,
        );
        lines.push(line);
    }
    let guests = GuestList::seal(lines)
        .map_err(|_| "actual operator routes cannot share one physical slot")?;
    // A head no operator line matches is answered, never by closing the connection (the caller
    // read `IncompleteMessage`, with nothing written): the operator slot has no data chain, so it is
    // the one unverified answer, as on the data listener for a caller nobody verified. The admin
    // chain is never run for it here: an admin credential is judged only at the admin door, under
    // its failure budget, so no path off the operator table is an oracle for one.
    let plan = PhysicalPlan::new(slot.into(), transport, guests, bindings)
        .map_err(|_| "operator physical plan does not cover its complete declaration table")?
        .with_unrouted();
    let prepared = prepared
        .with_physical(plan)
        .map_err(|_| "operator physical plan was already attached")?;
    Ok(Arc::new(NativeSlot {
        slot: slot.into(),
        prepared: Arc::new(prepared),
        data: Vec::new(),
        upgrades: Vec::new(),
        signed: Vec::new(),
        upgrade_carrier: None,
        data_chain: None,
        known: Vec::new(),
        connect_audiences: Vec::new(),
    }))
}

#[cfg(test)]
#[path = "tests/min3_physical.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/min3_export_routes.rs"]
mod min3_export_routes;
