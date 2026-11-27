// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::state::CurrentApp;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{on, MethodFilter, MethodRouter};
use busbar_contract::kinds::codes::endpoint::*;
use busbar_contract::route::{Route, RouteAuth, RouteMethod};
use std::collections::HashMap;
use std::sync::Arc;

const MAX_PLUGIN_HEADERS: usize = 64;

const PLUGIN_REQUEST_HEADERS_TRUNCATED_MARKER: &str = "x-busbar-headers-truncated";

/// The exact paths core itself serves. Core reserves no protocol path: a plane's routes (its member
/// catalog included) are the plane's own declarations, and a plugin route on a path a seated
/// plane mounts is refused when the generation is assembled ([`build_route_table_beside`]).
fn reserved_exact_paths() -> [&'static str; 6] {
    [
        "/healthz",
        "/livez",
        "/readyz",
        "/stats",
        crate::auth::exchange::AUTH_TOKEN_PATH,
        crate::connections::CONNECT_PATH,
    ]
}

/// Whether `path` is one core itself reserves (its health probes, `/stats`, `/auth/token`, the connect
/// door). A4: such a route is core's own, called server to server; the data chain's responders never run
/// on it and its answer carries no stamp.
pub fn is_core_reserved(path: &str) -> bool {
    reserved_exact_paths().contains(&path)
}

/// The plugin KIND that declared a route — drives namespace confinement (a hook is confined more
/// tightly than an export sink, which alone may claim the well-known `/metrics`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteKind {
    /// A `kind: export` sink (may claim `/metrics`; otherwise `/exports/<name>/*`).
    Export,
    /// A `kind: hook` policy (confined to `/hooks/<name>/*`).
    Hook,
}

pub trait PluginHttpDispatch: Send + Sync {
    fn handle_http(&self, req: &EndpointRequest) -> EndpointResponse;

    fn handle_http_with_app(
        &self,
        _app: &Arc<crate::state::App>,
        req: &EndpointRequest,
    ) -> EndpointResponse {
        self.handle_http(req)
    }
}

pub struct RouteDecl {
    pub owner: String,

    pub source_instance: String,

    pub dispatch_available: bool,

    pub kind: RouteKind,

    pub route: Route,

    pub scrape: bool,

    pub persistent: bool,

    pub dispatch: Arc<dyn PluginHttpDispatch>,
}

/// A registered, collision-checked, confinement-validated route entry.
#[derive(Clone)]
struct Registered {
    kind: RouteKind,
    auth: RouteAuth,
    owner: String,
    source_instance: String,
    dispatch_available: bool,
    persistent: bool,
    /// Declared by the instance core granted the host recorder (the admitted scrape sink).
    scrape: bool,
    dispatch: Arc<dyn PluginHttpDispatch>,
}

/// A read-only route policy of the completed application candidate.
#[derive(Debug, Clone, Copy)]
pub struct RouteDescriptor<'a> {
    /// The declaring instance.
    pub owner: &'a str,
    /// The exact configuration instance for placement (the boot instance for retained routes).
    pub source_instance: &'a str,
    /// Whether this candidate has an opened dispatcher for the declaration.
    pub dispatch_available: bool,
    /// This exact route retains its boot dispatcher after configuration removal.
    pub persistent: bool,
    /// The declaring kind.
    pub kind: RouteKind,
    /// The exact registered path.
    pub path: &'a str,
    /// The registered method.
    pub method: RouteMethod,
    /// The declared authentication policy.
    pub auth: RouteAuth,
}

/// The live plugin route table: the {path, method} → owning-plugin index the mounted handler and the
/// auth middleware both read off the CURRENT App snapshot. Built once per config apply from the
/// collision-checked declaration set; empty when no plugin declared a route (the production default
/// until export/hook plugins are wired into the App snapshot).
#[derive(Default)]
pub struct PluginRouteTable {
    /// Keyed by PATH with the (one- or two-entry) method list inline, NOT by `(String, RouteMethod)`
    /// pair: the pair key forced every per-request lookup ([`declared_auth`] from the auth
    /// middleware, [`dispatch`] from the mounted handler) to allocate a fresh `String` just to
    /// build a key it immediately dropped. A `HashMap<String, _>` answers a `&str` query through
    /// `Borrow`, so the hot-path lookups allocate nothing; the method walk inside one path's entry
    /// is over however many methods THAT path declared, which is one or two.
    by_path: HashMap<String, Vec<(RouteMethod, Registered)>>,
    persistent: std::collections::HashSet<String>,
}

impl PluginRouteTable {
    /// Replace the unpublished candidate's export declarations with its actual opened routes.
    pub fn with_export_routes(&self, declarations: Vec<RouteDecl>) -> Result<Self, String> {
        self.with_export_routes_beside(declarations, &[])
    }

    /// [`Self::with_export_routes`] beside the routes the seated plane instances mount
    /// ([`plane_routes`]): the one path-claim rule judges them in one claim space.
    pub fn with_export_routes_beside(
        &self,
        mut declarations: Vec<RouteDecl>,
        planes: &[PlaneRoute<'_>],
    ) -> Result<Self, String> {
        if declarations
            .iter()
            .any(|route| route.kind != RouteKind::Export)
        {
            return Err("export route assembly requires only export declarations".into());
        }
        for (path, entries) in &self.by_path {
            for (method, registered) in entries
                .iter()
                .filter(|(_, route)| route.kind != RouteKind::Export)
            {
                declarations.push(RouteDecl {
                    owner: registered.owner.clone(),
                    source_instance: registered.source_instance.clone(),
                    dispatch_available: registered.dispatch_available,
                    kind: registered.kind,
                    route: Route {
                        path: path.clone(),
                        method: *method,
                        auth: registered.auth,
                    },
                    scrape: false,
                    persistent: registered.persistent,
                    dispatch: registered.dispatch.clone(),
                });
            }
        }
        build_route_table_beside(declarations, planes)
    }

    /// Add this (prior) generation's boot-lifetime routes to a rebuilt generation's declarations:
    /// a persistent route retains its boot dispatcher for the life of the process, so a
    /// configuration generation built from the disk documents keeps it unless it declares that
    /// exact path and method itself.
    pub fn retain_persistent(&self, declarations: &mut Vec<RouteDecl>) {
        for path in &self.persistent {
            let Some(entries) = self.by_path.get(path) else {
                continue;
            };
            for (method, registered) in entries.iter().filter(|(_, route)| route.persistent) {
                if declarations
                    .iter()
                    .any(|decl| decl.route.path == *path && decl.route.method == *method)
                {
                    continue;
                }
                declarations.push(RouteDecl {
                    owner: registered.owner.clone(),
                    source_instance: registered.source_instance.clone(),
                    dispatch_available: registered.dispatch_available,
                    kind: registered.kind,
                    route: Route {
                        path: path.clone(),
                        method: *method,
                        auth: registered.auth,
                    },
                    scrape: registered.scrape,
                    persistent: true,
                    dispatch: registered.dispatch.clone(),
                });
            }
        }
    }

    pub fn for_listener(&self, guests: &crate::guest::GuestList) -> Self {
        let mut by_path = HashMap::new();
        for (path, entries) in &self.by_path {
            let entries: Vec<_> = entries.iter().filter(|(method, registered)| {
                guests.lines().iter().any(|line| {
                    matches!(&line.claimant, crate::guest::Claimant::Need(owner, _) if owner == &registered.source_instance)
                        && line.route.path == *path
                        && line.route.methods & busbar_contract::route::method_bit(method.as_str()) != 0
                        && registered.auth != RouteAuth::Admin
                })
            }).cloned().collect();
            if !entries.is_empty() {
                by_path.insert(path.clone(), entries);
            }
        }
        Self {
            by_path,
            persistent: self.persistent.clone(),
        }
    }

    pub fn descriptors(&self) -> Vec<RouteDescriptor<'_>> {
        let mut routes: Vec<_> = self
            .by_path
            .iter()
            .flat_map(|(path, entries)| {
                entries
                    .iter()
                    .map(move |(method, registered)| RouteDescriptor {
                        path,
                        method: *method,
                        auth: registered.auth,
                        owner: &registered.owner,
                        source_instance: &registered.source_instance,
                        dispatch_available: registered.dispatch_available,
                        persistent: registered.persistent,
                        kind: registered.kind,
                    })
            })
            .collect();
        routes.sort_by_key(|route| (route.path, route.method.as_str()));
        routes
    }

    pub fn empty() -> Self {
        Self::default()
    }

    fn mounts_for_plane(&self, admin: bool) -> Vec<(String, Vec<RouteMethod>)> {
        let mut by_path: std::collections::BTreeMap<String, Vec<RouteMethod>> =
            std::collections::BTreeMap::new();
        for (path, entries) in &self.by_path {
            for (method, reg) in entries {
                if (reg.auth == RouteAuth::Admin) == admin {
                    by_path.entry(path.clone()).or_default().push(*method);
                }
            }
        }
        by_path
            .into_iter()
            .map(|(p, mut ms)| {
                ms.sort_by_key(|m| m.as_str());
                (p, ms)
            })
            .collect()
    }

    pub fn paths(&self) -> std::collections::HashSet<String> {
        self.by_path.keys().cloned().collect()
    }

    pub fn declared_auth(&self, path: &str, method: &Method) -> Option<RouteAuth> {
        let rm = route_method_of(method)?;
        self.by_path
            .get(path)?
            .iter()
            .find(|(m, _)| *m == rm)
            .map(|(_, r)| r.auth)
    }

    fn dispatch(
        &self,
        path: &str,
        method: RouteMethod,
        app: &Arc<crate::state::App>,
        req: &EndpointRequest,
    ) -> Option<(String, EndpointResponse)> {
        self.by_path
            .get(path)?
            .iter()
            .find(|(m, _)| *m == method)
            .map(|(_, reg)| {
                (
                    reg.owner.clone(),
                    reg.dispatch.handle_http_with_app(app, req),
                )
            })
    }

    /// The admitted scrape sink's operator route at one of [`CORE_ADMIN_PATHS`]: `GET`, judged by
    /// the admin chain (`RouteAuth::Admin`), declared by the instance core granted the host
    /// recorder, with an opened dispatcher. No other route answers there.
    fn admin_scrape(&self, path: &str) -> Option<&Registered> {
        if !CORE_ADMIN_PATHS.contains(&path) {
            return None;
        }
        self.by_path
            .get(path)?
            .iter()
            .find(|(method, route)| {
                *method == RouteMethod::Get
                    && route.kind == RouteKind::Export
                    && route.scrape
                    && route.auth == RouteAuth::Admin
                    && route.dispatch_available
            })
            .map(|(_, route)| route)
    }
}

/// THE PLACEMENT HALF OF THE ONE PATH-CLAIM RULE (the overlap half is [`crate::path_claims`]): where one
/// declared route may be claimed at all. Its form first ([`crate::path_claims::claim_form`]); then core's
/// own paths, compared without letter case: the `/api` surface and everything under it, the exact paths
/// core serves ([`reserved_exact_paths`], and every path the installed issuer mounts on either listener,
/// read from its mounts in `core`), and the delegate surface. A hook is confined to `/hooks/<owner>/*`, an
/// export to `/exports/<owner>/*`: the prefix it owns alone, the only place a parameter or catch-all may
/// sit. The admitted scrape sink alone may also claim a free path, which is literal and outside every
/// instance's namespace (`/hooks`, `/exports`), so no catch-all ever shadows core or another instance.
fn confine(
    kind: RouteKind,
    owner: &str,
    path: &str,
    scrape: bool,
    core: &[String],
) -> Result<(), String> {
    let unclaimable =
        |detail: String| crate::diagnostics::coded::config_path_unclaimable(detail).to_string();
    // The path as a refusal shows it: bounded and escaped ([`shown`]).
    let shown_path = shown(path);
    if let Err(why) = crate::path_claims::claim_form(path) {
        return Err(unclaimable(format!(
            "plugin {owner:?} cannot register \"{shown_path}\" — {why}"
        )));
    }
    let folded = path.to_ascii_lowercase();
    if folded == "/api" || folded.starts_with("/api/") {
        return Err(unclaimable(format!(
            "plugin {owner:?} cannot register {shown_path} — the /api/* admin surface is reserved"
        )));
    }

    if reserved_exact_paths().contains(&folded.as_str())
        || core.contains(&folded)
        || crate::auth::delegate::claims_delegate_path(&folded)
    {
        return Err(unclaimable(format!(
            "plugin {owner:?} cannot register {shown_path} — it is a reserved core route"
        )));
    }

    let (noun, root) = match kind {
        RouteKind::Hook => ("hook", format!("/hooks/{owner}")),
        RouteKind::Export => ("export", format!("/exports/{owner}")),
    };
    if path == root || path.starts_with(&format!("{root}/")) {
        return Ok(());
    }
    if kind == RouteKind::Export && scrape {
        if path.contains('{') {
            return Err(unclaimable(format!(
                "plugin {owner:?} cannot register {shown_path} — a parameter or catch-all is claimable \
                 only under {root}/*, the prefix the instance owns alone"
            )));
        }
        let namespaced = ["/hooks", "/exports"]
            .iter()
            .any(|ns| folded == *ns || folded.starts_with(&format!("{ns}/")));
        if namespaced {
            return Err(unclaimable(format!(
                "plugin {owner:?} cannot register {shown_path} — /hooks/* and /exports/* are the \
                 namespaces of hook and export instances"
            )));
        }
        return Ok(());
    }
    Err(unclaimable(format!(
        "{noun} plugin {owner:?} cannot register {shown_path} — {noun} routes are confined to \
         {root}/*"
    )))
}

/// Every exact path the installed issuer mounts (its public routes on the data listener, its operator
/// pages on the admin listener), lower-cased, read from the mounts themselves so the reservation never
/// disagrees with them. Empty when this build links no issuer.
fn core_mounted_paths() -> Vec<String> {
    let routes = |router: crate::core_routes::CoreRouter| {
        let (_, table) = router.into_parts();
        table
            .routes()
            .iter()
            .map(|route| route.path.to_ascii_lowercase())
            .collect::<Vec<_>>()
    };
    let mut paths = routes(crate::issuer::seam::mount(
        crate::core_routes::CoreRouter::new(),
    ));
    paths.extend(routes(crate::issuer::seam::mount_operator(
        crate::core_routes::CoreRouter::new(),
    )));
    paths.sort();
    paths.dedup();
    paths
}

fn kind_noun(kind: RouteKind) -> &'static str {
    match kind {
        RouteKind::Hook => "hook",
        RouteKind::Export => "export",
    }
}

/// The most route claims one instance (a plugin instance or a plane instance) may make in one
/// generation: the overlap rule compares every pair of claims, so one more is refused before any
/// pair is compared.
pub const MAX_CLAIMS_PER_INSTANCE: usize = 256;

/// The most characters of a pattern a refusal shows.
const SHOWN_PATTERN_CHARS: usize = 120;

/// A route pattern as a refusal shows it: its first [`SHOWN_PATTERN_CHARS`] characters, escaped as
/// `{:?}` escapes them (a quote, a backslash or a control character is written as its escape),
/// without the surrounding quotes, and `…` when it was cut. A refusal never prints a declared
/// pattern raw or unbounded.
fn shown(pattern: &str) -> String {
    let cut: String = pattern.chars().take(SHOWN_PATTERN_CHARS).collect();
    let escaped = format!("{cut:?}");
    let inner = &escaped[1..escaped.len() - 1];
    if cut.len() < pattern.len() {
        format!("{inner}…")
    } else {
        inner.to_owned()
    }
}

/// The method bits a plugin route is served for, so its claim carries what is served: a GET route
/// is served for HEAD too ([`route_method_of`]).
fn served_bits(method: &RouteMethod) -> u32 {
    let bit = busbar_contract::route::method_bit(method.as_str());
    if *method == RouteMethod::Get {
        bit | busbar_contract::route::method_bit("HEAD")
    } else {
        bit
    }
}

/// A plane route's method bits as the verbs an operator reads (`GET|POST`).
fn plane_verbs(methods: u32) -> String {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
        .into_iter()
        .filter(|verb| methods & busbar_contract::route::method_bit(verb) != 0)
        .collect::<Vec<_>>()
        .join("|")
}

/// One route a seated plane instance mounts on the data listeners (a data or upgrade route), as the
/// one path-claim rule reads it beside the plugin routes.
#[derive(Clone, Copy, Debug)]
pub struct PlaneRoute<'a> {
    /// The plane instance.
    pub instance: &'a str,
    /// The route pattern as the plane declared it.
    pub pattern: &'a str,
    /// The route's method bits (`RouteRec.methods`).
    pub methods: u32,
}

/// Every route `seats` mount on the data listeners (each seat's data and upgrade routes), in seat
/// order: the plane claims [`build_route_table_beside`] judges beside the plugin routes.
#[must_use]
pub fn plane_routes(seats: &[crate::plane_driver::port::PortSeat]) -> Vec<PlaneRoute<'_>> {
    seats
        .iter()
        .flat_map(|seat| {
            let routes = seat.driver.routes();
            routes
                .data
                .iter()
                .chain(&routes.upgrade)
                .map(move |route| PlaneRoute {
                    instance: &seat.instance,
                    pattern: &route.pattern,
                    methods: route.methods,
                })
        })
        .collect()
}

/// The routes a plane image's describe states that core mounts on the data listeners (its data and
/// upgrade routes: every route that is not `ROUTE_ADMIN`, `ROUTE_LINE` or `ROUTE_RECOVERY`, as
/// `plane_driver::port_routes::plan` sorts them), as claims of `instance`: the same claims
/// [`plane_routes`] reads from a seat once the plane is open.
#[must_use]
pub fn described_plane_routes<'a>(
    instance: &'a str,
    routes: &'a [busbar_ports::plane::RouteInfo],
) -> Vec<PlaneRoute<'a>> {
    use busbar_plugin_abi::plane::{ROUTE_ADMIN, ROUTE_LINE, ROUTE_RECOVERY};
    routes
        .iter()
        .filter(|route| route.flags & (ROUTE_ADMIN | ROUTE_LINE | ROUTE_RECOVERY) == 0)
        .map(|route| PlaneRoute {
            instance,
            pattern: &route.pattern,
            methods: route.methods,
        })
        .collect()
}

/// One described plane route: (instance, pattern, methods).
type DescribedRoute = (Box<str>, Box<str>, u32);

/// The admitted plane images' data-listener routes, `(instance, pattern, methods)`, as the stage
/// that prepares the images publishes them ([`publish_described_plane_routes`]).
static DESCRIBED_PLANE_ROUTES: std::sync::RwLock<Vec<DescribedRoute>> =
    std::sync::RwLock::new(Vec::new());

/// Publish every admitted plane image's described data-listener routes ([`described_plane_routes`]),
/// replacing any set published before: the plane claims the configuration check judges beside the
/// plugin routes ([`build_route_table_beside_described`]), before any plane is open.
pub fn publish_described_plane_routes(routes: &[PlaneRoute<'_>]) {
    *DESCRIBED_PLANE_ROUTES
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = routes
        .iter()
        .map(|route| {
            (
                Box::from(route.instance),
                Box::from(route.pattern),
                route.methods,
            )
        })
        .collect();
}

/// [`build_route_table`] beside the published described plane routes: the configuration check
/// (boot preflight and `--validate`) judges the claims the boot judges with the seated planes
/// (`export::plugin::assemble_routes`), so the check and the boot agree. Only the instances
/// `seated` names are judged: the planes the candidate configuration seats. An admitted image the
/// configuration does not seat mounts nothing, so its routes claim nothing and refuse nothing.
pub fn build_route_table_beside_described(
    decls: Vec<RouteDecl>,
    seated: &dyn Fn(&str) -> bool,
) -> Result<PluginRouteTable, String> {
    let described = DESCRIBED_PLANE_ROUTES
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let planes: Vec<PlaneRoute<'_>> = described
        .iter()
        .filter(|(instance, _, _)| seated(instance))
        .map(|(instance, pattern, methods)| PlaneRoute {
            instance,
            pattern,
            methods: *methods,
        })
        .collect();
    build_route_table_beside(decls, &planes)
}

/// Judge every declaration by the one path-claim rule ([`confine`] for placement, then
/// [`crate::path_claims::first_overlap`] across all of them), then index them. Called once per
/// configuration generation at assembly (`appbuild`, boot preflight, and the opened export routes of
/// `export::assemble_routes`), before any listener mounts the table.
pub fn build_route_table(decls: Vec<RouteDecl>) -> Result<PluginRouteTable, String> {
    build_route_table_beside(decls, &[])
}

/// [`build_route_table`] beside the routes the seated plane instances mount.
pub fn build_route_table_beside(
    decls: Vec<RouteDecl>,
    planes: &[PlaneRoute<'_>],
) -> Result<PluginRouteTable, String> {
    let core = core_mounted_paths();
    let mut persistent = std::collections::HashSet::new();
    for decl in &decls {
        confine(decl.kind, &decl.owner, &decl.route.path, decl.scrape, &core)?;
        if decl.persistent {
            if !decl.scrape || decl.kind != RouteKind::Export {
                return Err(format!(
                    "plugin {:?} cannot retain an ungranted route",
                    decl.owner
                ));
            }
            persistent.insert(decl.route.path.clone());
        }
    }
    // Every claimant's pattern passes the one form check: a plane's as a plugin's ([`confine`]).
    for route in planes {
        if let Err(why) = crate::path_claims::claim_form(route.pattern) {
            return Err(
                crate::diagnostics::coded::config_path_unclaimable(format_args!(
                    "plane instance {:?} cannot claim \"{}\" — {why}",
                    route.instance,
                    shown(route.pattern)
                ))
                .to_string(),
            );
        }
    }
    // The table is one map both listeners read (dispatch is by path and method), so every plugin
    // claim is judged in one claim space, whichever listener mounts it; the seated planes' data and
    // upgrade routes are mounted on the data listeners beside it, so they are claims in it too.
    let owners: Vec<String> = planes
        .iter()
        .map(|route| format!("plane instance {:?}", route.instance))
        .chain(decls.iter().map(|decl| {
            format!(
                "{} instance {:?}",
                kind_noun(decl.kind),
                decl.source_instance
            )
        }))
        .collect();
    let claims: Vec<_> = planes
        .iter()
        .map(|route| (route.methods, route.pattern))
        .chain(
            decls
                .iter()
                .map(|decl| (served_bits(&decl.route.method), decl.route.path.as_str())),
        )
        .zip(&owners)
        .map(
            |((methods, pattern), owner)| crate::path_claims::PathClaim {
                listener: crate::path_claims::ListenerId::Data,
                methods,
                pattern,
                owner,
            },
        )
        .collect();
    // A free path: the scrape sink's literal route outside the prefix it owns alone ([`confine`]),
    // served on the data listener, where the plane routes it could take requests from are mounted.
    let kinds: Vec<crate::path_claims::Claimant> = planes
        .iter()
        .map(|_| crate::path_claims::Claimant::Plane)
        .chain(decls.iter().map(|decl| {
            let root = format!("/exports/{}", decl.owner);
            crate::path_claims::Claimant::Plugin {
                free: decl.scrape
                    && decl.route.auth != RouteAuth::Admin
                    && decl.route.path != root
                    && !decl.route.path.starts_with(&format!("{root}/")),
            }
        }))
        .collect();
    // One instance's claims are bounded before any pair is compared (the overlap rule is pairwise).
    let mut made: HashMap<&str, usize> = HashMap::new();
    for owner in &owners {
        let count = made.entry(owner.as_str()).or_default();
        *count += 1;
        if *count > MAX_CLAIMS_PER_INSTANCE {
            return Err(
                crate::diagnostics::coded::config_path_unclaimable(format_args!(
                    "{owner} makes more than {MAX_CLAIMS_PER_INSTANCE} route claims — an instance \
                     makes at most {MAX_CLAIMS_PER_INSTANCE}"
                ))
                .to_string(),
            );
        }
    }
    // A claim that names no method core knows meets no other claim's methods: it would pass the
    // overlap rule unjudged, so it is unclaimable.
    let known = busbar_contract::route::METHOD_ANY;
    if let Some(at) = claims
        .iter()
        .position(|claim| claim.methods == 0 || claim.methods & !known != 0)
    {
        return Err(
            crate::diagnostics::coded::config_path_unclaimable(format_args!(
                "{} cannot claim {} — its route names a method core does not know",
                owners[at],
                shown(claims[at].pattern)
            ))
            .to_string(),
        );
    }
    if let Some((first, second)) =
        crate::path_claims::first_overlap(&claims, &|at: usize| kinds[at])
    {
        let method = match second.checked_sub(planes.len()) {
            Some(at) => decls[at].route.method.as_str().to_string(),
            None => plane_verbs(claims[second].methods),
        };
        // Both patterns are named: the first claim's too when it is written differently (another
        // parameter name or letter case, a catch-all beside a parameter, a namespace it sits in).
        let first_owner = if claims[first].pattern == claims[second].pattern {
            owners[first].clone()
        } else {
            format!("{} ({})", owners[first], shown(claims[first].pattern))
        };
        return Err(crate::diagnostics::coded::config_path_claim_overlap(
            &owners[second],
            method,
            shown(claims[second].pattern),
            &first_owner,
        )
        .to_string());
    }
    let mut by_path: HashMap<String, Vec<(RouteMethod, Registered)>> = HashMap::new();
    for decl in decls {
        by_path.entry(decl.route.path.clone()).or_default().push((
            decl.route.method,
            Registered {
                kind: decl.kind,
                auth: decl.route.auth,
                owner: decl.owner,
                source_instance: decl.source_instance,
                dispatch_available: decl.dispatch_available,
                persistent: decl.persistent,
                scrape: decl.scrape,
                dispatch: decl.dispatch,
            },
        ));
    }
    Ok(PluginRouteTable {
        by_path,
        persistent,
    })
}

pub fn paths_awaiting_restart(
    installed: &PluginRouteTable,
    previous: &PluginRouteTable,
    boot_mounted: &std::collections::HashSet<String>,
) -> Vec<String> {
    let previous = previous.paths();

    let mut out: Vec<String> = installed
        .paths()
        .into_iter()
        .filter(|p| {
            !boot_mounted.contains(p) && !previous.contains(p) && !installed.persistent.contains(p)
        })
        .collect();
    out.sort();
    out
}

pub fn route_method_of(method: &Method) -> Option<RouteMethod> {
    match *method {
        Method::GET | Method::HEAD => Some(RouteMethod::Get),
        Method::POST => Some(RouteMethod::Post),
        Method::PUT => Some(RouteMethod::Put),
        Method::PATCH => Some(RouteMethod::Patch),
        Method::DELETE => Some(RouteMethod::Delete),
        _ => None,
    }
}

pub fn method_filter_of(m: RouteMethod) -> MethodFilter {
    match m {
        RouteMethod::Get => MethodFilter::GET,
        RouteMethod::Post => MethodFilter::POST,
        RouteMethod::Put => MethodFilter::PUT,
        RouteMethod::Patch => MethodFilter::PATCH,
        RouteMethod::Delete => MethodFilter::DELETE,
    }
}

/// The admin-listener paths core serves itself. Their text scrape is answered by the admitted
/// scrape route when that instance declares one there ([`admin_text_scrape`]).
const CORE_ADMIN_PATHS: [&str; 2] = ["/metrics", "/metrics/hooks"];

/// CC-40: the text scrape of the admin listener's `/metrics` or `/metrics/hooks`, answered by the
/// admitted scrape route when that instance declares one there, else `None` (core encodes it).
/// Called only from core's own admin handler for the path, after the admin chain and the named verb
/// admitted the caller exactly as for core's encoder: the route moves no admission. The sink sees
/// the method, the path and the caller's `Accept`, and no other header (never the admin
/// credential). With `telemetry.enabled: false`, `/metrics` keeps core's documented refusal.
pub async fn admin_text_scrape(
    app: Arc<crate::state::App>,
    path: &'static str,
    accept: Option<&axum::http::HeaderValue>,
) -> Option<Response> {
    if path == "/metrics" && crate::snapshot::explicitly_off() {
        return None;
    }
    app.plugin_routes.admin_scrape(path)?;
    let request = EndpointRequest {
        method: RouteMethod::Get.as_str().to_string(),
        path: path.to_string(),
        query: String::new(),
        headers: accept
            .and_then(|value| value.to_str().ok())
            .map(|value| vec![("accept".to_string(), value.to_string())])
            .unwrap_or_default(),
        body: Vec::new(),
    };
    let served = tokio::task::spawn_blocking(move || {
        let route = app.plugin_routes.admin_scrape(path)?;
        let response = route.dispatch.handle_http_with_app(&app, &request);
        Some(relay_response(&route.owner, path, response))
    })
    .await;
    match served {
        Ok(response) => response,
        Err(_) => Some(StatusCode::BAD_GATEWAY.into_response_stub()),
    }
}

pub fn mount_plugin_routes(
    mut router: axum::Router<Arc<crate::state::AppHandle>>,
    table: &PluginRouteTable,
    admin: bool,
) -> axum::Router<Arc<crate::state::AppHandle>> {
    for (path, methods) in table.mounts_for_plane(admin) {
        // The admin listener serves its own `/metrics` and `/metrics/hooks` (core's handler, which
        // hands their text scrape to the admitted scrape route); a plugin route on either would
        // collide with it.
        if admin && CORE_ADMIN_PATHS.contains(&path.as_str()) {
            continue;
        }
        let mut mr: Option<MethodRouter<Arc<crate::state::AppHandle>>> = None;
        for m in methods {
            let filter = method_filter_of(m);
            mr = Some(match mr {
                None => on(filter, plugin_route_dispatch),
                Some(existing) => existing.on(filter, plugin_route_dispatch),
            });
        }
        if let Some(mr) = mr {
            router = router.route(&path, mr);
        }
    }
    router
}

async fn plugin_route_dispatch(
    CurrentApp(app): CurrentApp,
    method: Method,
    uri: Uri,
    consumed: Option<axum::extract::Extension<crate::auth::ConsumedCredentials>>,
    mut headers: HeaderMap,
    body: Bytes,
) -> Response {
    crate::auth::ConsumedCredentials::strip_from(consumed.as_deref(), &mut headers);
    let Some(rm) = route_method_of(&method) else {
        return StatusCode::METHOD_NOT_ALLOWED.into_response_stub();
    };
    let path = uri.path().to_string();
    let ep_req = EndpointRequest {
        method: rm.as_str().to_string(),
        path: path.clone(),
        query: uri.query().unwrap_or("").to_string(),
        headers: project_request_headers(&headers),
        body: body.to_vec(),
    };

    let served = tokio::task::spawn_blocking(move || {
        app.plugin_routes
            .dispatch(&path, rm, &app, &ep_req)
            .map(|(owner, resp)| relay_response(&owner, &path, resp))
    })
    .await;
    match served {
        Ok(Some(resp)) => resp,

        Ok(None) => StatusCode::NOT_FOUND.into_response_stub(),

        Err(_) => StatusCode::BAD_GATEWAY.into_response_stub(),
    }
}

fn project_request_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut non_text = false;
    let mut projected: Vec<(String, String)> = headers
        .iter()
        .filter(|(name, _)| name.as_str() != "authorization")
        .filter_map(|(name, value)| match value.to_str() {
            Ok(value) => Some((name.as_str().to_string(), value.to_string())),
            Err(_) => {
                non_text = true;
                None
            }
        })
        .collect();
    if non_text || projected.len() > MAX_PLUGIN_HEADERS {
        metrics::counter!(crate::snapshot::PLUGIN_REQUEST_HEADERS_TRUNCATED_TOTAL).increment(1);

        tracing::debug!(
            header_count = projected.len(),
            cap = MAX_PLUGIN_HEADERS,
            non_text,
            "inbound request headers cannot be fully projected; truncating the projection \
             forwarded to the plugin and marking it with {PLUGIN_REQUEST_HEADERS_TRUNCATED_MARKER} so \
             the plugin cannot mistake an incomplete header set for a complete one"
        );
        projected.truncate(MAX_PLUGIN_HEADERS.saturating_sub(1));
        projected.push((
            PLUGIN_REQUEST_HEADERS_TRUNCATED_MARKER.to_string(),
            "true".to_string(),
        ));
    }
    projected
}

struct ResponseBytes {
    bytes: Vec<u8>,
    #[cfg(test)]
    retired: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl ResponseBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            #[cfg(test)]
            retired: None,
        }
    }
}

impl AsRef<[u8]> for ResponseBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for ResponseBytes {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.as_mut_slice().zeroize();
        #[cfg(test)]
        if let Some(retired) = &self.retired {
            retired.store(
                self.bytes.iter().all(|b| *b == 0),
                std::sync::atomic::Ordering::SeqCst,
            );
        }
    }
}

fn relay_response(owner: &str, path: &str, resp: EndpointResponse) -> Response {
    use axum::http::{HeaderName, HeaderValue};

    let body = ResponseBytes::new(resp.body);
    if resp.headers.len() > MAX_PLUGIN_HEADERS {
        metrics::counter!(crate::snapshot::PLUGIN_RESPONSE_HEADERS_REJECTED_TOTAL).increment(1);

        static REJECT_WARNED: std::sync::LazyLock<
            std::sync::Mutex<std::collections::HashSet<String>>,
        > = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));
        let first = {
            let mut set = REJECT_WARNED.lock().unwrap_or_else(|e| e.into_inner());
            set.insert(format!("{owner}:{path}"))
        };
        if first {
            tracing::error!(
                plugin = owner,
                route = path,
                header_count = resp.headers.len(),
                cap = MAX_PLUGIN_HEADERS,
                "plugin response exceeded the header-count cap; rejecting with 502 rather than \
                 silently relaying a truncated header set to the external client"
            );
        } else {
            tracing::debug!(
                plugin = owner,
                route = path,
                header_count = resp.headers.len(),
                cap = MAX_PLUGIN_HEADERS,
                "plugin response again exceeded the header-count cap; rejecting with 502"
            );
        }
        return StatusCode::BAD_GATEWAY.into_response_stub();
    }
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for (name, value) in resp.headers {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            builder = builder.header(n, v);
        }
    }
    builder
        .body(Body::from(Bytes::from_owner(body)))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response_stub())
}

trait StatusResponseExt {
    fn into_response_stub(self) -> Response;
}
impl StatusResponseExt for StatusCode {
    fn into_response_stub(self) -> Response {
        Response::builder()
            .status(self)
            .body(Body::empty())
            .expect("a bare-status response is always well-formed")
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/plugin_routes_tests.rs"]
mod tests;
