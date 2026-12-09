// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A plane's routes, and where core mounts them (IF §8.6 RouteRec, §12.11, §12.24, §12.27; PLANE-DRIVER.md
//! slice 8). [`plan`] reads `PlanePort::routes()` once, at open, with the caller class and admission each
//! route states (`PlanePort::route_caller`, `PlanePort::route_admission`), and sorts them:
//!
//! * `data`: mounted on the data listeners (a `ROUTE_CATALOG` route is answered with `render(RENDER_CATALOG)`);
//! * `admin`: `ROUTE_ADMIN`, mounted on the admin router under the instance's admin mount, behind the admin scope
//!   middleware, with the plane's `D_ADMIN_OPENAPI` fragment merged into the admin document;
//! * `upgrade`: `ROUTE_UPGRADE`, the §12.27 message transport upgrade sequence;
//! * `line`: the one `ROUTE_LINE` route, bound to the process's stdin/stdout carrier, **never mounted**;
//! * `recovery`: `ROUTE_RECOVERY` routes, where core delivers durable-work polls ([`recovery_request`]),
//!   **never mounted** (no client can reach them).
//!
//! The adapter already refuses a describe that breaks these rules; the plan re-checks them, because a mount table
//! is where a wrong flag becomes an exposed route. Each mounted route carries its effective class set (§12.11):
//! the operator's `routes.<id>.auth` when it lies inside the route's caller set (`route_who`), else the lowest
//! bit (no class adds `route_who::TICKET`: an issued credential is a step of the HOLDER chain).

use std::sync::Arc;
use std::time::Duration;

use busbar_plugin_sdk::plane::{
    ADMIN_HYDRATE, ROUTE_ADMIN, ROUTE_CATALOG, ROUTE_LINE, ROUTE_RECOVERY, ROUTE_UPGRADE,
    RQ_RECOVERY,
};
use busbar_ports::plane::{route_who, PlaneIn, PlanePort, RouteInfo};
use busbar_ports::{CallCx, PortError};

use super::port_auth::effective_classes;
use crate::auth::route_record::{
    wire, Charges, Money, PlaneMethods, RecordRefused, RouteRecord, Who,
};

/// How long the plane has to answer one admin call.
const ADMIN_GRACE: Duration = Duration::from_secs(30);

/// One route as core mounts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mounted {
    pub route: u32,
    pub methods: u32,
    pub flags: u32,
    pub auth: u32,
    /// The class set the route runs under (§12.11).
    pub effective: u32,
    pub pattern: Box<str>,
    /// The route's declared resource kinds: the route's own list, shared.
    pub resource_kinds: Arc<[Box<str>]>,
    /// A `ROUTE_CATALOG` route.
    pub catalog: bool,
    /// The route's record as its plane stated it (D_ROUTE_CALLER, D_ROUTE_ADMISSION), built and
    /// validated when the route was mounted ([`plan`]). It is the one source of the route's
    /// admission: a route that states none is not mounted, it refuses its plane.
    pub record: RouteRecord,
}

/// The route table of one plane instance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortRoutes {
    pub data: Vec<Mounted>,
    pub admin: Vec<Mounted>,
    pub upgrade: Vec<Mounted>,
    pub line: Option<Mounted>,
    pub recovery: Vec<Mounted>,
    /// The OpenAPI fragment of the admin routes.
    pub admin_openapi: Option<String>,
    /// The mutation budget class each admin route declares, read once from the fragment
    /// ([`RATE_CLASS_EXTENSION`]); a route with none spends its path's class.
    pub admin_rates: Vec<AdminRate>,
}

/// THE OpenAPI EXTENSION a plane writes on an operation of one of its admin routes, in its
/// D_ADMIN_OPENAPI fragment, to declare the mutation budget class that operation spends at core's
/// admin gate. Its one value is the config class's label (`"config"`): a plane may hold its own
/// verb to the tighter config budget (a trust verb that reaches an operator-named endpoint and
/// replaces the recorded observation), never loosen one. Absent: the path's class.
const RATE_CLASS_EXTENSION: &str = "x-busbar-rate-class";

/// One admin route's DECLARED mutation budget class, for the methods whose operation declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminRate {
    /// The D_ROUTE id.
    pub route: u32,
    /// The method bits whose operation declares [`Self::class`].
    pub methods: u32,
    pub class: crate::ratelimit::MutationClass,
}

/// Why a plane's routes cannot be mounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteRefused {
    /// The route states no admission (plane 1.0: one D_ROUTE_ADMISSION per route, no default).
    NoAdmission { route: u32 },
    /// The route's stated record is incomplete or contradicts itself.
    Record { route: u32, why: RecordRefused },
    /// The route's mask names no usable class, or the operator's choice lies outside it.
    Classes { route: u32 },
    /// ROUTE_ADMIN, ROUTE_LINE, ROUTE_RECOVERY or ROUTE_UPGRADE beside another ROUTE_* bit (CATALOG included).
    Flags { route: u32 },
    /// A ROUTE_ADMIN route whose callers are not exactly `route_who::OPERATOR`.
    AdminAuth { route: u32 },
    /// A ROUTE_RECOVERY route whose callers are not exactly `route_who::PRINCIPAL`.
    RecoveryAuth { route: u32 },
    /// Resource admission requires unambiguous kinds on a principal HTTP data route.
    Resources { route: u32 },
    /// ROUTE_ADMIN routes and no D_ADMIN_OPENAPI.
    AdminWithoutOpenapi,
    /// A [`RATE_CLASS_EXTENSION`] declaration core cannot apply: on an operation no admin route of
    /// the plane serves, on a read, or naming a class other than config.
    AdminRate { pattern: Box<str> },
    /// More than one ROUTE_LINE route.
    TwoLines,
    /// A data or upgrade route on a path core reserves for its issuer of credentials
    /// (`issuer::seam::public_paths`): the plane would answer in the issuer's place.
    Reserved { route: u32, pattern: Box<str> },
    /// A data or upgrade route on core's delegated-credential surface (`/auth/delegate` or a path
    /// under it, `auth::delegate`): the plane would mint, list or revoke delegates in core's place.
    DelegateReserved { route: u32, pattern: Box<str> },
    /// Two routes of one mounted surface that the core router cannot both mount: it would panic at
    /// mount. Both patterns, as the plane declared them.
    Conflict { first: Box<str>, second: Box<str> },
}

impl std::fmt::Display for RouteRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoAdmission { route } => write!(f, "route {route} states no admission"),
            Self::Record { route, why } => write!(f, "route {route}: {why}"),
            Self::Classes { route } => write!(f, "route {route} names no usable auth class"),
            Self::Flags { route } => {
                write!(f, "route {route} combines route flags that do not combine")
            }
            Self::AdminAuth { route } => write!(f, "admin route {route} is not operator-only"),
            Self::RecoveryAuth { route } => {
                write!(f, "recovery route {route} is not principal-only")
            }
            Self::Resources { route } => {
                write!(f, "route {route} has invalid resource admission metadata")
            }
            Self::AdminWithoutOpenapi => f.write_str("admin routes without an OpenAPI fragment"),
            Self::AdminRate { pattern } => write!(
                f,
                "admin path {pattern} declares {RATE_CLASS_EXTENSION} where core cannot apply it: \
                 only `config`, on a mutating operation of one of the plane's admin routes"
            ),
            Self::TwoLines => f.write_str("more than one line route"),
            Self::Reserved { route, pattern } => write!(
                f,
                "route {route} claims {pattern}, a path core reserves for its issuer of credentials"
            ),
            Self::DelegateReserved { route, pattern } => write!(
                f,
                "route {route} claims {pattern}, a path core reserves for delegated credentials \
                 ({})",
                crate::auth::delegate::AUTH_DELEGATE_PATH
            ),
            Self::Conflict { first, second } => write!(
                f,
                "route pattern {first} conflicts with {second}: the router cannot mount both"
            ),
        }
    }
}

impl std::error::Error for RouteRefused {}

/// The record `r` states through its port: the admission and money units its plane declared
/// (`PlanePort::route_admission`, `PlanePort::route_charges`), read once, here. A route states no
/// credential header and no challenge (1.6.0): its carriers and its 401 challenge come from its
/// bound auth instances (D_CARRIER, D_CHALLENGE), so the record is built with neither.
///
/// The loader already judged the admission by the contract's load rules against the image's own
/// methods (`vocab::route1::check_caller`); the mount table sees a port, not a method table, so the three
/// rules that ask what the image implements are the loader's alone and are not asked again here.
fn stated_record(
    port: &dyn PlanePort,
    r: &RouteInfo,
    auth: u32,
) -> Result<RouteRecord, RouteRefused> {
    let (scope, money, callers, walk_kind) = port
        .route_admission(r.route)
        .ok_or(RouteRefused::NoAdmission { route: r.route })?;
    let refused = |why| RouteRefused::Record {
        route: r.route,
        why,
    };
    let item = wire::AdmissionItem {
        route: r.route,
        scope,
        money,
        callers,
        walk_kind,
    };
    let mut record = RouteRecord::from_wire(r.flags, auth, None, &r.resource_kinds, &item, None)
        .ok_or_else(|| refused(RecordRefused::Admission))?
        .with_charges(port.route_charges(r.route))
        // Resolved once, here: a route charges only fee units its plane declares (a route that
        // states no charges, every one it declares).
        .declaring(crate::auth::route_record::FeeUnits::of(
            port.usage_classes().iter().map(|declared| &*declared.class),
        ));
    record
        .validate(
            r.methods,
            PlaneMethods {
                render: true,
                select_resources: true,
                upstream: true,
            },
        )
        .map_err(refused)?;
    // A route that moves no money may still open a counted unit (a walk): it charges no class, so
    // every count its plane reports is dropped and it settles at nothing.
    if record.money == Money::None {
        record.charges = Charges::Only(Arc::from([]));
    }
    Ok(record)
}

/// Sorts `port`'s routes into the mount table, each with the record it states. `configured` is the
/// operator's `routes.<id>.auth` class set, if any.
///
/// # Errors
/// A [`RouteRefused`] naming the first route that cannot be mounted.
pub fn plan(
    port: &dyn PlanePort,
    configured: &dyn Fn(u32) -> Option<u32>,
) -> Result<PortRoutes, RouteRefused> {
    const SPECIAL: u32 = ROUTE_ADMIN | ROUTE_LINE | ROUTE_RECOVERY | ROUTE_UPGRADE;
    const ALL: u32 = SPECIAL | ROUTE_CATALOG;
    let admin_openapi = port.admin_openapi();
    let mut table = PortRoutes {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "construction: once per instance open, bounded by the plane image's declared route count"
            )
        )]
        admin_openapi: admin_openapi.map(str::to_owned),
        ..PortRoutes::default()
    };
    let mut any_admin = false;
    for r in port.routes() {
        // The callers the route admits, from the caller class it states (the one derivation,
        // `Who::of_route`). A port that states no class hands the bits core already derived
        // (`RouteInfo.auth`, core-internal `route_who`: the loader fills it from the same class and
        // refuses a plugin's nonzero RouteRec.auth), so no plugin mask is read here.
        let auth = match port.route_caller(r.route) {
            Some(class) => Who::of_route(
                Some(class),
                r.flags,
                port.route_admission(r.route)
                    .map(|(scope, money, callers, _)| (scope, money, callers)),
            ),
            None => r.auth,
        };
        if !r.resource_kinds.is_empty() {
            let mut kinds = std::collections::BTreeSet::new();
            if r.flags != 0
                || auth != route_who::PRINCIPAL
                || r.resource_kinds.len() > 8
                || r.resource_kinds.iter().any(|kind| {
                    !busbar_plugin_sdk::resource_admission::valid_kind(kind) || !kinds.insert(kind)
                })
            {
                return Err(RouteRefused::Resources { route: r.route });
            }
        }
        let special = r.flags & SPECIAL;
        let alone = special == 0 || (r.flags & ALL == special && special.count_ones() == 1);
        if !alone {
            return Err(RouteRefused::Flags { route: r.route });
        }
        let effective = effective_classes(auth, configured(r.route))
            .map_err(|_| RouteRefused::Classes { route: r.route })?;
        if special == ROUTE_ADMIN && auth != route_who::OPERATOR {
            return Err(RouteRefused::AdminAuth { route: r.route });
        }
        if special == ROUTE_RECOVERY && auth != route_who::PRINCIPAL {
            return Err(RouteRefused::RecoveryAuth { route: r.route });
        }
        let mounted = Mounted {
            record: stated_record(port, r, auth)?,
            route: r.route,
            methods: r.methods,
            flags: r.flags,
            auth,
            effective,
            pattern: r.pattern.clone(),
            resource_kinds: Arc::clone(&r.resource_kinds),
            catalog: r.flags & ROUTE_CATALOG != 0,
        };
        match special {
            ROUTE_ADMIN => {
                any_admin = true;
                table.admin.push(mounted);
            }
            ROUTE_UPGRADE => table.upgrade.push(mounted),
            ROUTE_LINE => {
                if table.line.replace(mounted).is_some() {
                    return Err(RouteRefused::TwoLines);
                }
            }
            ROUTE_RECOVERY => table.recovery.push(mounted),
            _ => table.data.push(mounted),
        }
    }
    if any_admin && admin_openapi.is_none() {
        return Err(RouteRefused::AdminWithoutOpenapi);
    }
    refuse_reserved(
        table.data.iter().chain(&table.upgrade),
        &crate::issuer::seam::public_paths(),
    )?;
    refuse_admin_overlap(&table.admin)?;
    table.admin_rates = declared_rates(&table.admin, admin_openapi)?;
    declare_stated_kinds(&table);
    declare_checked_kinds(port.checked_kinds());
    Ok(table)
}

/// Refuses a data or upgrade route on a path core reserves (`reserved`, the issuer's exact paths,
/// and the delegated-credential surface, `auth::delegate`), whatever its method: the path is core's,
/// so a plane serving any verb there would answer beside (or, where the methods meet, instead of)
/// core. The issuer's paths hold no parameter, and the router prefers a literal to a parameter, so
/// only an equal pattern lands on one. The delegate surface holds `{id}` under its collection, so
/// every pattern at or under `/auth/delegate` lands on it.
fn refuse_reserved<'a>(
    mounted: impl Iterator<Item = &'a Mounted>,
    reserved: &[String],
) -> Result<(), RouteRefused> {
    for m in mounted {
        if reserved.iter().any(|path| path.as_str() == &*m.pattern) {
            return Err(RouteRefused::Reserved {
                route: m.route,
                pattern: m.pattern.clone(),
            });
        }
        if crate::auth::delegate::claims_delegate_path(&m.pattern) {
            return Err(RouteRefused::DelegateReserved {
                route: m.route,
                pattern: m.pattern.clone(),
            });
        }
    }
    Ok(())
}

/// Refuses admin routes of this plane the admin surface cannot hold apart, by the one path-claim
/// rule (`path_claims::first_overlap`, the plane's own routes as one owner's claims): one shape
/// under a shared method, or two patterns the router could not both mount. The data and upgrade
/// routes are claims of the data listeners, judged by the same rule with the plugin routes when
/// the generation is assembled (`plugin_routes::build_route_table_beside`).
fn refuse_admin_overlap(admin: &[Mounted]) -> Result<(), RouteRefused> {
    use crate::path_claims::{first_overlap, Claimant, ListenerId, PathClaim};
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "construction: once per instance open, bounded by the plane image's declared admin route count"
        )
    )]
    let claims: Vec<PathClaim<'_>> = admin
        .iter()
        .map(|m| PathClaim {
            listener: ListenerId::Admin,
            methods: m.methods,
            pattern: &m.pattern,
            owner: "",
        })
        .collect();
    match first_overlap(&claims, &|_: usize| Claimant::Plane) {
        Some((first, second)) => Err(RouteRefused::Conflict {
            first: admin[first].pattern.clone(),
            second: admin[second].pattern.clone(),
        }),
        None => Ok(()),
    }
}

/// The route method bit of an OpenAPI operation key, its case ignored: the key is upper-cased in a
/// buffer of the longest method's length (`OPTIONS`, `CONNECT`); a longer key names no method.
fn method_bit_of(op: &str) -> u32 {
    const LONGEST_METHOD: usize = "OPTIONS".len();
    let mut upper = [0u8; LONGEST_METHOD];
    let Some(held) = upper.get_mut(..op.len()) else {
        return 0;
    };
    held.copy_from_slice(op.as_bytes());
    held.make_ascii_uppercase();
    std::str::from_utf8(held).map_or(0, busbar_contract::route::method_bit)
}

/// The budget class each of `admin`'s operations declares in the plane's admin fragment `openapi`
/// (a JSON object keyed by admin path pattern, each a path item keyed by lowercase method). Every
/// [`RATE_CLASS_EXTENSION`] the fragment states must be core's to apply: `"config"`, on a mutating
/// method of an admin route whose pattern is that key; any other refuses the plane, so a
/// declaration never silently fails to hold a verb to its budget. A fragment that is not a JSON
/// object declares nothing.
fn declared_rates(
    admin: &[Mounted],
    openapi: Option<&str>,
) -> Result<Vec<AdminRate>, RouteRefused> {
    use crate::ratelimit::MutationClass;
    use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
    use busbar_contract::route::method_bit;
    let mutating = ["POST", "PUT", "PATCH", "DELETE"]
        .into_iter()
        .fold(0, |bits, verb| bits | method_bit(verb));
    let fragment =
        openapi.and_then(|text| busbar_contract::json::parse_value(text.as_bytes()).ok());
    let mut rates = std::collections::BTreeMap::<u32, u32>::new();
    let Some(paths) = fragment
        .as_ref()
        .and_then(busbar_contract::json::Value::as_object)
    else {
        return Ok(Vec::new());
    };
    for (pattern, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        for (op, operation) in item {
            let Some(declared) = operation.get(RATE_CLASS_EXTENSION) else {
                continue;
            };
            let refused = || RouteRefused::AdminRate {
                pattern: pattern.into(),
            };
            let bit = method_bit_of(op);
            if bit & mutating == 0 || declared.as_str() != Some(MutationClass::Config.label()) {
                return Err(refused());
            }
            let route = admin
                .iter()
                .find(|m| &*m.pattern == pattern && m.methods & bit != 0)
                .ok_or_else(refused)?;
            *rates.entry(route.route).or_default() |= bit;
        }
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "construction: once per instance open, bounded by the plane image's declared admin route count; the Vec is the table's owned answer"
        )
    )]
    Ok(rates
        .into_iter()
        .map(|(route, methods)| AdminRate {
            route,
            methods,
            class: MutationClass::Config,
        })
        .collect())
}

/// The scope kinds the records of every plane mounted in this process state (their walk kind and
/// their selected kinds), every kind alike: none is core's. A MIN-3 plane declares its kinds here
/// and nowhere else, so these are the kinds a key may be granted beside the declared planes' own
/// (`governance::plane_declares_kind`). Additive for the process: a kind is never withdrawn, and
/// a grant of a kind no mounted route states matches no route.
static STATED_KINDS: std::sync::RwLock<std::collections::BTreeSet<Box<str>>> =
    std::sync::RwLock::new(std::collections::BTreeSet::new());

/// Add the kinds of a plane whose every route was accepted. A refused plane declares nothing.
fn declare_stated_kinds(table: &PortRoutes) {
    let records = table
        .data
        .iter()
        .chain(&table.admin)
        .chain(&table.upgrade)
        .chain(&table.line)
        .chain(&table.recovery)
        .map(|mounted| &mounted.record);
    declare_kinds(records);
}

fn declare_kinds<'a>(records: impl Iterator<Item = &'a RouteRecord>) {
    declare_kind_names(records.flat_map(|record| record.scope.kinds()));
}

/// The kinds a plane checks a caller's grant under that no route of it states (its describe's
/// `D_CHECKED_KIND`, read by the loader): declared with the route-stated kinds of the same plane.
fn declare_checked_kinds(checked: &[Box<str>]) {
    declare_kind_names(checked.iter().map(|kind| &**kind));
}

fn declare_kind_names<'a>(names: impl Iterator<Item = &'a str>) {
    let mut kinds = STATED_KINDS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // CALLER-KEY B6: core's caller-credential grant kind is never a plane's, whatever reached here (the root
    // refuses a describe stating it before this; this is the last line, not the only one).
    for kind in
        names.filter(|kind| *kind != crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND)
    {
        if !kinds.contains(kind) {
            kinds.insert(kind.into());
        }
    }
}

/// Every word a loaded plane image's describe can make a scope kind of (CALLER-KEY B6, designer 2A-sec-B AB1): each
/// admission's walk kind, each route's resource kinds (a selecting route's kinds become scope kinds of the plane's
/// root term) and the kinds it checks grants under, whether or not its describe builds whole: what
/// [`declare_described_kinds`] may declare, read off the same items. The root refuses a describe stating core's
/// grant kind among them (`auth_bindings::caller_source::reserved_kind_refusal`) at every door.
#[must_use]
pub fn described_kinds(
    routes: &[RouteInfo],
    admissions: &[wire::AdmissionItem<'_>],
    checked: &[Box<str>],
) -> Vec<Box<str>> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "construction: once per loaded image describe, bounded by its declared route, admission and checked-kind counts"
        )
    )]
    admissions
        .iter()
        .map(|admission| admission.walk_kind)
        .filter(|kind| !kind.is_empty())
        .map(Box::<str>::from)
        .chain(
            routes
                .iter()
                .flat_map(|route| route.resource_kinds.iter().cloned()),
        )
        .chain(checked.iter().cloned())
        .collect()
}

/// Add the kinds a loaded plane image's describe states, before any instance opens: each route's
/// record built from its `D_ROUTE` and `D_ROUTE_ADMISSION` (and `D_ROUTE_RESOURCES`) exactly as
/// [`plan`] builds it at mount, and the kinds it checks grants under that no route states
/// (`D_CHECKED_KIND`, `checked`), so the configuration's `role_bindings.*.allowed_<root term>` are
/// judged against the kinds the loaded planes will state, on the first boot as on every later one.
/// A describe with a route that states no admission, or whose admission builds no record, declares
/// nothing, its checked kinds included (as a refused plane declares nothing at mount).
///
/// `root_term` is the describe's `D_ROOT_TERM`: the plane's grant is named `allowed_<root term>`
/// and grants every kind declared here, its routes' kinds first
/// ([`crate::plane_grants::grant::declare_root_term`]). A describe without one names no grant.
pub fn declare_described_kinds(
    root_term: Option<&str>,
    routes: &[RouteInfo],
    admissions: &[wire::AdmissionItem<'_>],
    checked: &[Box<str>],
) {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "construction: once per loaded image describe, bounded by its declared route count"
        )
    )]
    let Some(records) = routes
        .iter()
        .map(|route| {
            let admission = admissions.iter().find(|item| item.route == route.route)?;
            RouteRecord::from_wire(
                route.flags,
                route.auth,
                None,
                &route.resource_kinds,
                admission,
                None,
            )
        })
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    declare_kinds(records.iter());
    declare_checked_kinds(checked);
    if let Some(term) = root_term {
        crate::plane_grants::grant::declare_root_term(
            term,
            records
                .iter()
                .flat_map(|record| record.scope.kinds())
                .chain(checked.iter().map(|kind| &**kind))
                .filter(|kind| {
                    *kind != crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND
                }),
        );
    }
}

/// Whether a mounted route's record states `kind`.
pub fn kind_stated(kind: &str) -> bool {
    STATED_KINDS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(kind)
}

/// The request core originates to deliver a durable-work poll (§12.24 step 3): a GET on the recovery route the
/// WORK_OPEN target matched, with that target's path and query, `RQ_RECOVERY`, `work` = the reference WORK_OPEN
/// answered, identity = the principal restored from the work row, `auth` = `route_who::PRINCIPAL` (a recovery route
/// admits a holder only, [`RouteRefused::RecoveryAuth`]; the loader tells the plane `CALLER_HOLDER`). It has no client; the caller discards the client
/// side.
#[must_use]
pub fn recovery_request<'a>(
    route: &'a Mounted,
    work: &'a str,
    identity: &'a [u8],
    target: &'a str,
    request_id: u64,
) -> PlaneIn<'a> {
    let (path, query) = target_parts(target);
    PlaneIn {
        route: route.route,
        flags: RQ_RECOVERY,
        auth: route_who::PRINCIPAL,
        method: "GET",
        path,
        query,
        headers: &[],
        identity,
        request_id,
        carrier: 0,
        work,
        ticket_record: &[],
    }
}

/// A WORK target's path and query (no fragment): `/jobs/1?cursor=2` is (`/jobs/1`, `cursor=2`).
#[must_use]
fn target_parts(target: &str) -> (&str, &str) {
    let target = target.split('#').next().unwrap_or_default();
    target.split_once('?').unwrap_or((target, ""))
}

/// The recovery route a WORK target's path lies on (the same match WORK_OPEN was admitted under), if any.
#[must_use]
pub fn recovery_route<'r>(routes: &'r PortRoutes, target: &str) -> Option<&'r Mounted> {
    use busbar_contract::route::{path_matches, PATH_PATTERN};
    let (path, _) = target_parts(target);
    routes
        .recovery
        .iter()
        .find(|route| path_matches(PATH_PATTERN, &route.pattern, path))
}

fn admin_cx() -> CallCx {
    // The node's monotonic clock, read once for this call: the deadline is set from it and the
    // plane is handed it.
    let mono_ns = crate::store::monotonic_ns();
    CallCx {
        deadline: busbar_contract::mono_instant::instant_at(mono_ns) + ADMIN_GRACE,
        request_id: 0,
        stack: Default::default(),
        mono_ns,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

/// `admin(ADMIN_HYDRATE)`: `stored` = the records the plane asked core to keep, handed back at start.
///
/// # Errors
/// The plane refused, failed or faulted.
pub async fn admin_hydrate(port: &dyn PlanePort, stored: &[u8]) -> Result<Vec<u8>, PortError> {
    port.admin(admin_cx(), ADMIN_HYDRATE, stored).await
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_routes_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod limit_bounds {
    use super::*;

    /// ADMIN_GRACE is 30 s: an admin call's deadline is exactly 30 s after the one monotonic clock
    /// reading the plane is handed with it (not 29 s, not 31 s).
    #[test]
    fn admin_grace_fires_at_its_published_value() {
        assert_eq!(ADMIN_GRACE, Duration::from_secs(30));
        let cx = admin_cx();
        let read = busbar_contract::mono_instant::instant_at(cx.mono_ns);
        assert_eq!(cx.deadline, read + Duration::from_secs(30));
        assert!(cx.deadline > read + Duration::from_secs(29));
        assert!(cx.deadline < read + Duration::from_secs(31));
        assert_eq!(cx.request_id, 0, "an admin call is made for no request");
    }
}
