// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §8.6, §12.11, §12.24, §12.27 (PLANE-DRIVER slice 8): which of a plane's routes core mounts where, the
//! recovery request core originates, and the CATALOG and HYDRATE admin calls.

use std::sync::Mutex;

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{
    ADMIN_HYDRATE, ROUTE_ADMIN, ROUTE_CATALOG, ROUTE_LINE, ROUTE_RECOVERY, ROUTE_UPGRADE,
    RQ_RECOVERY,
};
use busbar_ports::plane::{
    route_who, PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
};
use busbar_ports::{CallCx, PortError};

use super::{admin_hydrate, recovery_request, PortRoutes, RouteRefused};

fn route(id: u32, flags: u32, auth: u32, pattern: &str) -> RouteInfo {
    RouteInfo {
        route: id,
        methods: 1,
        flags,
        auth,
        pattern: pattern.into(),
        cred_header: None,
        resource_kinds: Default::default(),
    }
}

fn none(_: u32) -> Option<u32> {
    None
}

/// The admission the test port states for `r`: a catalog walks the plane's kind `pool`, a route
/// that names resource kinds selects them, every other route states scope none; no money, shared callers.
/// (The rows below test where a route mounts; the record's own rules are in `auth::inbound_table`.)
fn stated(r: &RouteInfo) -> (u32, u32, u32, &'static str) {
    use busbar_plugin_sdk::plane::{
        CALLERS_SHARED, MONEY_NONE, SCOPE_NONE, SCOPE_SELECTED, SCOPE_WALK,
    };
    let (scope, walk) = if r.flags == ROUTE_CATALOG {
        (SCOPE_WALK, "pool")
    } else if !r.resource_kinds.is_empty() {
        (SCOPE_SELECTED, "")
    } else {
        (SCOPE_NONE, "")
    };
    (scope, MONEY_NONE, CALLERS_SHARED, walk)
}

/// The mount table of a port that declares `routes`, each with the admission [`stated`] gives it.
fn plan(
    routes: &[RouteInfo],
    admin_openapi: Option<&str>,
    configured: &dyn Fn(u32) -> Option<u32>,
) -> Result<PortRoutes, RouteRefused> {
    super::plan(&port(routes, admin_openapi, true), configured)
}

/// A port that declares `routes`; `states`: whether it states their admissions.
fn port(routes: &[RouteInfo], admin_openapi: Option<&str>, states: bool) -> Admin {
    Admin {
        seen: Mutex::default(),
        routes: routes.to_vec(),
        openapi: admin_openapi.map(str::to_owned),
        states,
        checked: Vec::new(),
        answer: Err(()),
    }
}

/// A route that moves no money charges no class, so the counted unit a walk on it is served on settles
/// at exactly nothing, whatever its plane reports.
#[test]
fn a_mounted_route_that_moves_no_money_charges_no_class() {
    use crate::auth::route_record::{Charges, Money};
    let table = plan(
        &[route(1, 0, route_who::PRINCIPAL, "/v1/card")],
        None,
        &none,
    )
    .unwrap();
    let card = &table.data[0].record;
    assert_eq!(card.money, Money::None);
    assert_eq!(card.charges, Charges::Only(std::sync::Arc::from([])));
}

/// The record's one path: what the port states for a route is the record its `Mounted` carries.
#[test]
fn a_mounted_route_carries_the_record_its_plane_stated() {
    use crate::auth::route_record::{Money, RecordRefused, RouteClass, Scope, Who};
    let table = plan(
        &[
            route(1, 0, route_who::PRINCIPAL, "/v1/chat"),
            route(2, ROUTE_CATALOG, route_who::PRINCIPAL, "/v1/models"),
        ],
        None,
        &none,
    )
    .unwrap();
    let chat = &table.data[0].record;
    assert_eq!(chat.class, RouteClass::Data);
    assert!(chat.who.is(Who::PRINCIPAL));
    assert!(chat.scope.is_none() && chat.scope_stated);
    assert_eq!(chat.money, Money::None);
    assert_eq!(table.data[1].record.scope, Scope::walk("pool"));

    // A port that states no admission for a route mounts nothing: the plane is refused.
    let silent = port(&[route(7, 0, route_who::PRINCIPAL, "/x")], None, false);
    assert_eq!(
        super::plan(&silent, &none).unwrap_err(),
        RouteRefused::NoAdmission { route: 7 }
    );

    // A record that contradicts itself refuses the plane, naming the route and the field: a
    // catalog a public caller could list has no key to walk a scope for.
    assert_eq!(
        plan(
            &[route(2, ROUTE_CATALOG, route_who::PUBLIC, "/v1/models")],
            None,
            &none
        )
        .unwrap_err(),
        RouteRefused::Record {
            route: 2,
            why: RecordRefused::OpenRouteCarriesScopeOrMoney
        }
    );
}

/// COMPLIANCE X4: a restricted key of a plane's own kind (a tool kind, an agent kind) can be
/// granted only once a kind is declared, and a MIN-3 plane declares its kinds in its route
/// records, nowhere else. A kind a mounted route states is a declared kind, added for the process;
/// a plane refused at mount declares nothing. No kind is core's: `pool` is declared by the plane
/// whose route walks it, like any other kind.
#[test]
fn restricted_key_kinds_are_the_kinds_mounted_route_records_state() {
    use crate::governance::plane_declares_kind;
    let mut selects = route(1, 0, route_who::PRINCIPAL, "/plane-a");
    selects.resource_kinds = vec![Box::<str>::from("x4_mounted_tool")].into();
    assert!(!plane_declares_kind("x4_mounted_tool"));
    plan(&[selects], None, &none).unwrap();
    assert!(
        plane_declares_kind("x4_mounted_tool"),
        "a kind a mounted route's record states can be granted to a key"
    );

    // A plane whose routes cannot all be mounted declares none of its kinds.
    let mut refused_selects = route(1, 0, route_who::PRINCIPAL, "/plane-b");
    refused_selects.resource_kinds = vec![Box::<str>::from("x4_refused_agent")].into();
    assert_eq!(
        plan(
            &[
                refused_selects,
                route(2, ROUTE_LINE, route_who::PRINCIPAL, "/l1"),
                route(3, ROUTE_LINE, route_who::PRINCIPAL, "/l2"),
            ],
            None,
            &none
        )
        .unwrap_err(),
        RouteRefused::TwoLines
    );
    assert!(!plane_declares_kind("x4_refused_agent"));

    // A catalog walking `pool` declares `pool` as it declares any kind: no kind is privileged.
    plan(
        &[route(2, ROUTE_CATALOG, route_who::PRINCIPAL, "/v1/models")],
        None,
        &none,
    )
    .unwrap();
    assert!(
        super::kind_stated("pool"),
        "a walk kind `pool` is stated by the plane that walks it, like any other kind"
    );
}

/// TOOLKIND: the kinds a plane checks grants under that no route states (`D_CHECKED_KIND`)
/// are declared when the plane mounts, as its route-stated kinds are; a plane refused at mount
/// declares none of them.
#[test]
fn role_binding_plane_scope_checked_kinds_are_declared_at_mount() {
    use crate::governance::plane_declares_kind;
    let checked = |routes: &[RouteInfo], kind: &str| {
        let mut port = port(routes, None, true);
        port.checked = vec![Box::<str>::from(kind)];
        super::plan(&port, &none)
    };
    assert!(checked(
        &[
            route(1, ROUTE_LINE, route_who::PRINCIPAL, "/l1"),
            route(2, ROUTE_LINE, route_who::PRINCIPAL, "/l2"),
        ],
        "toolkind_refused_tool",
    )
    .is_err());
    assert!(!plane_declares_kind("toolkind_refused_tool"));

    assert!(!plane_declares_kind("toolkind_mounted_tool"));
    checked(
        &[route(1, 0, route_who::PRINCIPAL, "/plane-a")],
        "toolkind_mounted_tool",
    )
    .unwrap();
    assert!(
        plane_declares_kind("toolkind_mounted_tool"),
        "a kind a mounted plane checks can be granted to a key"
    );
}

#[test]
fn resource_metadata_cannot_activate_unsupported_or_ambiguous_mounts() {
    let mut r = route(1, 0, route_who::PRINCIPAL, "/x");
    r.resource_kinds = vec![Box::<str>::from("pool")].into();
    assert_eq!(
        plan(&[r.clone()], None, &none).unwrap().data[0].resource_kinds,
        r.resource_kinds
    );
    for kinds in [
        vec![Box::<str>::from("Pool")],
        vec!["pool".into(), "pool".into()],
        vec!["pool".into(); 9],
    ] {
        r.resource_kinds = kinds.into();
        assert!(plan(&[r.clone()], None, &none).is_err());
    }
    r.resource_kinds = vec![Box::<str>::from("pool")].into();
    r.auth = route_who::PUBLIC;
    assert!(plan(&[r.clone()], None, &none).is_err());
    r.auth = route_who::PRINCIPAL;
    r.flags = ROUTE_UPGRADE;
    assert!(plan(&[r], None, &none).is_err());
}

#[test]
fn routes_are_mounted_where_their_flags_say_and_line_and_recovery_are_never_mounted() {
    let routes = [
        route(1, 0, route_who::PRINCIPAL, "/v1/chat"),
        route(2, ROUTE_CATALOG, route_who::PRINCIPAL, "/v1/models"),
        route(3, ROUTE_ADMIN, route_who::OPERATOR, "/stats"),
        route(4, ROUTE_UPGRADE, route_who::PRINCIPAL, "/v1/realtime"),
        route(5, ROUTE_LINE, route_who::PRINCIPAL, "/line"),
        route(6, ROUTE_RECOVERY, route_who::PRINCIPAL, "/v1/poll"),
    ];
    let p = plan(&routes, Some("{}"), &none).unwrap();
    let ids = |v: &[super::Mounted]| v.iter().map(|m| m.route).collect::<Vec<_>>();
    assert_eq!(ids(&p.data), vec![1, 2]);
    assert_eq!(ids(&p.admin), vec![3]);
    assert_eq!(ids(&p.upgrade), vec![4]);
    assert_eq!(p.line.as_ref().map(|m| m.route), Some(5));
    assert_eq!(ids(&p.recovery), vec![6]);
    assert_eq!(p.admin_openapi.as_deref(), Some("{}"));
    assert!(
        p.data[1].catalog,
        "the catalog route is answered with render(RENDER_CATALOG)"
    );
    assert!(!p.data[0].catalog);
}

#[test]
fn a_mounted_route_carries_its_effective_classes_and_the_operators_choice_wins_inside_the_mask() {
    // A key or a ticket: the one pair of callers the route record lets share a route.
    let routes = [route(1, 0, route_who::PRINCIPAL | route_who::TICKET, "/x")];
    // By default the lowest bit: no class adds TICKET (an issued credential is a step of the HOLDER chain).
    let by_default = plan(&routes, None, &none).unwrap();
    assert_eq!(by_default.data[0].effective, route_who::PRINCIPAL);
    let chosen = plan(&routes, None, &|r| (r == 1).then_some(route_who::PRINCIPAL)).unwrap();
    assert_eq!(chosen.data[0].effective, route_who::PRINCIPAL);
    let chosen = plan(&routes, None, &|r| (r == 1).then_some(route_who::TICKET)).unwrap();
    assert_eq!(chosen.data[0].effective, route_who::TICKET);
    let both = route_who::PRINCIPAL | route_who::TICKET;
    let chosen = plan(&routes, None, &|r| (r == 1).then_some(both)).unwrap();
    assert_eq!(chosen.data[0].effective, both);
    // A mask that mixes an optional caller with a key is not a record: the plane is refused.
    let mixed = [route(
        1,
        0,
        route_who::PRINCIPAL | route_who::OPTIONAL,
        "/x",
    )];
    assert_eq!(
        plan(&mixed, None, &none).unwrap_err(),
        RouteRefused::Record {
            route: 1,
            why: crate::auth::route_record::RecordRefused::Who
        }
    );
}

#[test]
fn a_route_with_no_usable_class_or_a_class_outside_its_mask_refuses_the_plane() {
    let none_usable = [route(1, 0, 0, "/x")];
    assert_eq!(
        plan(&none_usable, None, &none).unwrap_err(),
        RouteRefused::Classes { route: 1 }
    );
    let outside = [route(2, 0, route_who::PRINCIPAL, "/x")];
    assert_eq!(
        plan(&outside, None, &|_| Some(route_who::PUBLIC)).unwrap_err(),
        RouteRefused::Classes { route: 2 }
    );
}

#[test]
fn admin_routes_need_the_operator_class_and_an_openapi_fragment() {
    let routes = [route(3, ROUTE_ADMIN, route_who::OPERATOR, "/stats")];
    assert_eq!(
        plan(&routes, None, &none).unwrap_err(),
        RouteRefused::AdminWithoutOpenapi
    );
    let wrong = [route(3, ROUTE_ADMIN, route_who::PRINCIPAL, "/stats")];
    assert_eq!(
        plan(&wrong, Some("{}"), &none).unwrap_err(),
        RouteRefused::AdminAuth { route: 3 }
    );
}

#[test]
fn flags_that_do_not_combine_refuse_the_plane() {
    for flags in [
        ROUTE_UPGRADE | ROUTE_CATALOG,
        ROUTE_LINE | ROUTE_ADMIN,
        ROUTE_RECOVERY | ROUTE_UPGRADE,
        ROUTE_ADMIN | ROUTE_CATALOG,
    ] {
        let routes = [route(9, flags, route_who::OPERATOR, "/x")];
        assert_eq!(
            plan(&routes, Some("{}"), &none).unwrap_err(),
            RouteRefused::Flags { route: 9 },
            "flags {flags:#x}"
        );
    }
}

/// Routes that only differ by a static segment, or share a path on disjoint methods, mount and are
/// admitted by `plan`. A plane's data and upgrade routes the router cannot both mount are claims
/// of the data listeners, refused at assembly by the one path-claim rule naming both patterns: the
/// five conflicting pairs this test held moved to
/// `plugin_routes` tests `path_claim_one_plane_instance_routes_the_router_cannot_mount_are_refused_naming_both_patterns`.
#[test]
fn a_mountable_data_route_set_is_admitted_by_plan() {
    let mut post = route(2, 0, route_who::PRINCIPAL, "/same/path");
    post.methods = 2;
    for routes in [
        vec![
            route(1, 0, route_who::PRINCIPAL, "/model/{model}/converse"),
            route(2, 0, route_who::PRINCIPAL, "/model/list"),
            route(3, 0, route_who::PRINCIPAL, "/model/{model}/invoke"),
        ],
        vec![route(1, 0, route_who::PRINCIPAL, "/same/path"), post],
        vec![
            route(1, 0, route_who::PRINCIPAL, "/src/{*filepath}"),
            route(2, 0, route_who::PRINCIPAL, "/src/static"),
        ],
    ] {
        plan(&routes, None, &none).expect("a mountable route set is admitted");
    }
}

/// OAUTH-CORE S12 (ISSUER-PATH-RESERVE): a data or upgrade route on a path core reserves for its
/// issuer is refused whatever its method, naming the route and the path; a parameter or catch-all
/// beside a reserved literal, or a longer path under it, is not a claim on it (the router prefers
/// the literal).
#[test]
fn a_route_on_a_reserved_issuer_path_refuses_the_plane_naming_route_and_path() {
    let reserved = ["/authorize".to_owned(), "/token".to_owned()];
    let mut get = route(2, 0, route_who::PRINCIPAL, "/authorize");
    get.methods = 1;
    let mut post = route(1, 0, route_who::PRINCIPAL, "/token");
    post.methods = 2;
    for (claim, id, path) in [(post, 1, "/token"), (get, 2, "/authorize")] {
        let table =
            plan(&[claim], None, &none).expect("the route mounts where nothing is reserved");
        let error = super::refuse_reserved(table.data.iter().chain(&table.upgrade), &reserved)
            .expect_err("a route on a reserved path is refused");
        assert_eq!(
            error,
            RouteRefused::Reserved {
                route: id,
                pattern: path.into()
            }
        );
        let text = error.to_string();
        assert!(
            text.contains(&format!("route {id}")) && text.contains(path),
            "the refusal names the route and the path: {text}"
        );
    }
    let upgrade = plan(
        &[route(3, ROUTE_UPGRADE, route_who::PRINCIPAL, "/token")],
        None,
        &none,
    )
    .expect("the upgrade route mounts where nothing is reserved");
    assert!(
        super::refuse_reserved(upgrade.data.iter().chain(&upgrade.upgrade), &reserved).is_err(),
        "an upgrade route on a reserved path is refused too"
    );
    let beside = plan(
        &[
            route(1, 0, route_who::PRINCIPAL, "/{name}"),
            route(2, 0, route_who::PRINCIPAL, "/token/{id}"),
            route(3, 0, route_who::PRINCIPAL, "/v1/token"),
        ],
        None,
        &none,
    )
    .expect("the routes mount");
    assert_eq!(
        super::refuse_reserved(beside.data.iter().chain(&beside.upgrade), &reserved),
        Ok(()),
        "only an equal pattern claims a reserved path"
    );
}

/// A2-HTTP (A2 design section 5): `/auth/delegate` and every path under it are core's delegated-
/// credential surface. A plane's data or upgrade route on the collection or under it is refused by
/// the planner itself, whatever its method and on every boot, naming the route and the path; a
/// parameter beside the `delegate` literal, or a path that only shares a prefix of its segment,
/// is not a claim on it.
#[test]
fn a_route_on_the_delegate_surface_refuses_the_plane_naming_route_and_path() {
    let mut post = route(1, 0, route_who::PRINCIPAL, "/auth/delegate");
    post.methods = busbar_contract::route::METHOD_POST;
    let get = route(2, 0, route_who::PRINCIPAL, "/auth/delegate");
    let mut delete = route(3, 0, route_who::PRINCIPAL, "/auth/delegate/{id}");
    delete.methods = busbar_contract::route::METHOD_DELETE;
    let under = route(4, 0, route_who::PRINCIPAL, "/auth/delegate/{*rest}");
    let upgrade = route(5, ROUTE_UPGRADE, route_who::PRINCIPAL, "/auth/delegate");
    for (claim, id, path) in [
        (post, 1, "/auth/delegate"),
        (get, 2, "/auth/delegate"),
        (delete, 3, "/auth/delegate/{id}"),
        (under, 4, "/auth/delegate/{*rest}"),
        (upgrade, 5, "/auth/delegate"),
    ] {
        let error = match plan(&[claim], None, &none) {
            Ok(_) => panic!("route {id} on {path} is planned beside core's delegate surface"),
            Err(error) => error,
        };
        assert_eq!(
            error,
            RouteRefused::DelegateReserved {
                route: id,
                pattern: path.into()
            }
        );
        let text = error.to_string();
        assert!(
            text.contains(&format!("route {id}")) && text.contains(path),
            "the refusal names the route and the path: {text}"
        );
    }
    plan(
        &[
            route(1, 0, route_who::PRINCIPAL, "/auth/{name}"),
            route(2, 0, route_who::PRINCIPAL, "/auth/delegates"),
            route(3, 0, route_who::PRINCIPAL, "/v1/auth/delegate"),
        ],
        None,
        &none,
    )
    .expect("a parameter beside the literal, or another path, is no claim on the delegate surface");
}

/// The router (matchit 0.8) normalises parameter names: two parameters at one position conflict
/// only when the patterns are otherwise one route. A plane's named and ad hoc paths
/// (`/{pool}/v1/messages`, `/{provider}/{model}/v1/messages`) mount side by side, as matchit's own
/// insert tests mount `/cmd/{tool}/{sub}` beside `/cmd/{xxx}/names`. `plan` judges the plane's admin
/// routes (`refuse_admin_overlap`): two that normalise to one route (a parameter inside a segment
/// included) are refused, naming both. Data routes are judged at assembly by the path-claim rule
/// (`path_claims_tests::a_plane_s_data_routes_that_normalise_to_one_route_are_refused_naming_both`).
#[test]
fn parameters_named_differently_at_one_position_conflict_only_when_the_routes_are_otherwise_one() {
    for (first, second) in [
        ("/{pool}/v1/messages", "/{provider}/{model}/v1/messages"),
        ("/cmd/{tool}/{sub}", "/cmd/{xxx}/names"),
        ("/cmd/{tool}", "/cmd/{xxx}/{sub}"),
    ] {
        let routes = [
            route(1, 0, route_who::PRINCIPAL, first),
            route(2, 0, route_who::PRINCIPAL, second),
        ];
        plan(&routes, None, &none)
            .unwrap_or_else(|e| panic!("{first} beside {second} mounts: {e}"));
    }
    for (first, second) in [
        ("/x/{foo}/bar", "/x/{bar}/bar"),
        ("/user_{name}", "/user_{bar}"),
    ] {
        let routes = [
            route(1, ROUTE_ADMIN, route_who::OPERATOR, first),
            route(2, ROUTE_ADMIN, route_who::OPERATOR, second),
        ];
        let error = plan(&routes, Some("{}"), &none)
            .expect_err(&format!("{first} beside {second} must be refused"))
            .to_string();
        assert!(
            error.contains(first) && error.contains(second),
            "the refusal names both patterns: {error}"
        );
    }
}

#[test]
fn more_than_one_line_route_refuses_the_plane() {
    let routes = [
        route(1, ROUTE_LINE, route_who::PRINCIPAL, "/a"),
        route(2, ROUTE_LINE, route_who::PRINCIPAL, "/b"),
    ];
    assert_eq!(
        plan(&routes, None, &none).unwrap_err(),
        RouteRefused::TwoLines
    );
}

#[test]
fn the_recovery_request_is_a_principal_request_on_the_recovery_route_carrying_the_work_reference() {
    let m = plan(
        &[route(6, ROUTE_RECOVERY, route_who::PRINCIPAL, "/v1/poll")],
        None,
        &none,
    )
    .unwrap();
    let identity = b"identity-records";
    let req = recovery_request(&m.recovery[0], "ref-1", identity, "/v1/poll", 77);
    assert_eq!(req.route, 6);
    assert_eq!(req.flags & RQ_RECOVERY, RQ_RECOVERY);
    assert_eq!(req.work, "ref-1");
    assert_eq!(req.auth, route_who::PRINCIPAL);
    assert_eq!(req.identity, identity);
    assert_eq!(
        (req.method, req.path, req.request_id, req.carrier),
        ("GET", "/v1/poll", 77, 0)
    );
}

/// IF §12.24 step 3: the poll's path and query are the WORK_OPEN target's, not the route pattern (the route
/// only selected the poll).
#[test]
fn the_recovery_request_carries_the_path_and_query_of_the_work_target() {
    let m = plan(
        &[route(6, ROUTE_RECOVERY, route_who::PRINCIPAL, "/v1/jobs")],
        None,
        &none,
    )
    .unwrap();
    let req = recovery_request(&m.recovery[0], "ref-2", b"id", "/v1/jobs/42?cursor=7", 9);
    assert_eq!((req.path, req.query), ("/v1/jobs/42", "cursor=7"));
    let bare = recovery_request(&m.recovery[0], "ref-2", b"id", "/v1/jobs/42", 9);
    assert_eq!((bare.path, bare.query), ("/v1/jobs/42", ""));
}

/// A plane that answers `admin` with the op it was called with, recorded.
struct Admin {
    seen: Mutex<Vec<(u32, Vec<u8>)>>,
    /// The route table this port declares, and its admin OpenAPI fragment.
    routes: Vec<RouteInfo>,
    openapi: Option<String>,
    /// Whether the port states its routes' admissions (a port that does not mounts nothing).
    states: bool,
    /// The kinds this port checks grants under that no route states (`D_CHECKED_KIND`).
    checked: Vec<Box<str>>,
    answer: Result<Vec<u8>, ()>,
}

fn refused() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl PlanePort for Admin {
    fn routes(&self) -> &[RouteInfo] {
        &self.routes
    }
    fn route_admission(&self, route: u32) -> Option<(u32, u32, u32, &str)> {
        if !self.states {
            return None;
        }
        self.routes.iter().find(|r| r.route == route).map(stated)
    }
    fn checked_kinds(&self) -> &[Box<str>] {
        &self.checked
    }
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }
    fn usage_classes(&self) -> &[UsageClass] {
        &[]
    }
    fn usage_shared(&self) -> std::sync::Arc<[UsageClass]> {
        Default::default()
    }
    fn facts(&self) -> u64 {
        0
    }
    fn tick_s(&self) -> Option<u64> {
        None
    }
    fn admin_openapi(&self) -> Option<&str> {
        self.openapi.as_deref()
    }
    fn charge(&self, _: busbar_plugin_sdk::fail::FaultReason) {}
    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        Err(refused())
    }
    fn upstream(
        &self,
        _: &mut PlaneSession,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn piece(
        &self,
        _: &mut PlaneSession,
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn rewrite(
        &self,
        _: &mut PlaneSession,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn end(&self, _: PlaneSession, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(refused())
    }
    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn probe(
        &self,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        Err(refused())
    }
    fn demux(&self, _: &str, _: &[u8], _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(refused())
    }
    fn admin<'a>(
        &'a self,
        _: CallCx,
        op: u32,
        arg: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
        self.seen.lock().unwrap().push((op, arg.to_vec()));
        Box::pin(async move { self.answer.clone().map_err(|()| refused()) })
    }
}

#[tokio::test]
async fn hydrate_is_an_admin_op_and_its_answer_goes_to_core_as_it_is() {
    let port = Admin {
        seen: Mutex::default(),
        routes: Vec::new(),
        openapi: None,
        states: true,
        checked: Vec::new(),
        answer: Ok(b"answer".to_vec()),
    };
    assert_eq!(admin_hydrate(&port, b"stored").await.unwrap(), b"answer");
    assert_eq!(
        *port.seen.lock().unwrap(),
        vec![(ADMIN_HYDRATE, b"stored".to_vec())]
    );
    let failing = Admin {
        seen: Mutex::default(),
        routes: Vec::new(),
        openapi: None,
        states: true,
        checked: Vec::new(),
        answer: Err(()),
    };
    assert!(admin_hydrate(&failing, b"stored").await.is_err());
}

/// APPROVE-RATE: a plane declares the mutation budget class of an admin route it adds, as data in
/// its D_ADMIN_OPENAPI fragment (`x-busbar-rate-class: config` on the operation); the mount table
/// carries it and the admin gate's classifier applies it to that route's method alone, naming no
/// plane. A declaration core cannot apply (a class other than config, on a read, or on an
/// operation none of the plane's admin routes serves) refuses the plane rather than leave a trust
/// verb on the looser CRUD budget without a word.
#[test]
fn a_plane_declares_the_config_budget_for_its_own_admin_route() {
    use crate::ratelimit::MutationClass;
    use busbar_contract::route::method_bit;
    let admin = |id: u32, methods: u32, pattern: &str| RouteInfo {
        methods,
        ..route(id, ROUTE_ADMIN, route_who::OPERATOR, pattern)
    };
    let (get, post) = (method_bit("GET"), method_bit("POST"));
    let routes = [
        admin(8, get, "/health"),
        admin(9, post, "/registrations/{name}/connect"),
    ];
    let declared = r#"{"/registrations/{name}/connect":{"post":{"x-busbar-rate-class":"config"}},
        "/health":{"get":{"summary":"reads"}},"components":{"schemas":{}}}"#;
    let table = plan(&routes, Some(declared), &none).unwrap();
    assert_eq!(
        table.admin_rates,
        vec![super::AdminRate {
            route: 9,
            methods: post,
            class: MutationClass::Config,
        }]
    );
    assert!(
        plan(&routes, Some("{}"), &none)
            .unwrap()
            .admin_rates
            .is_empty(),
        "a fragment that declares nothing declares no class"
    );

    let refused = |fragment: &str, pattern: &str| {
        assert_eq!(
            plan(&routes, Some(fragment), &none).unwrap_err(),
            RouteRefused::AdminRate {
                pattern: pattern.into()
            },
            "{fragment}"
        );
    };
    refused(
        r#"{"/registrations/{name}/connect":{"post":{"x-busbar-rate-class":"crud"}}}"#,
        "/registrations/{name}/connect",
    );
    refused(
        r#"{"/health":{"get":{"x-busbar-rate-class":"config"}}}"#,
        "/health",
    );
    refused(
        r#"{"/registrations/{name}/approve":{"post":{"x-busbar-rate-class":"config"}}}"#,
        "/registrations/{name}/approve",
    );
    refused(
        r#"{"/registrations/{name}/connect":{"delete":{"x-busbar-rate-class":"config"}}}"#,
        "/registrations/{name}/connect",
    );
}

/// IF §8.6: the plane has exactly 30 s to answer one admin call: the deadline it is handed is the
/// clock reading core took for the call plus 30 s.
#[test]
fn an_admin_call_deadline_is_exactly_thirty_seconds_after_its_clock_reading() {
    use std::time::Duration;
    assert_eq!(super::ADMIN_GRACE, Duration::from_secs(30));
    let cx = super::admin_cx();
    let read = busbar_contract::mono_instant::instant_at(cx.mono_ns);
    assert!(
        cx.deadline > read + Duration::from_secs(29),
        "29 s in, the admin call's time is not up"
    );
    assert_eq!(cx.deadline.duration_since(read), Duration::from_secs(30));
}
