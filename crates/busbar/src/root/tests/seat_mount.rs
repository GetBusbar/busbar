// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D6: a plane that states its mount (D_MOUNT) is one protected resource, `<public_url><mount>`, and core
//! binds the seat to it with no route challenge stated (CF8 audience binding; the resource a plane's mount
//! names under `<public_url>`). Without a public URL to name the resource, a route of
//! that plane that reads a caller's credential is not mounted: it is never served unbound (a plain key, or a
//! token minted for another resource, admitted). The plane here is a kind-neutral fake that states routes and
//! a mount; every judgement under test is core's.

use std::sync::Arc;

use busbar_contract::route::METHOD_POST;
use busbar_contract::services::Caller;
use busbar_kernel::auth::native_data::NativeDataRoute;
use busbar_kernel::host_services::KernelServices;
use busbar_kernel::plane_driver::port::{PortDriver, PortSeat};
use busbar_kernel::plane_driver::port_intents::{IntentHost, Looked, Namespace};
use busbar_kernel::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};
use busbar_plugin_abi::fail::FaultReason;
use busbar_plugin_abi::host_side::caller::BoxFut;
use busbar_plugin_abi::plane::{AUTH_PRINCIPAL, AUTH_PUBLIC};
use busbar_ports::plane::{
    PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
};
use busbar_ports::{CallCx, PortError};

use super::seat_audience;

const PUBLIC_URL: &str = "https://gw.example";
const MOUNT: &str = "/example";
const RESOURCE: &str = "https://gw.example/example";
/// The plane's one route that reads no credential.
const PUBLIC_ROUTE: u32 = 3;

fn refused() -> PortError {
    PortError::Call(busbar_plugin_abi::fail::CallError::NotDeclared)
}

/// A plane that states routes, optionally one route challenge and a mount, and serves nothing.
struct Mounted {
    routes: Vec<RouteInfo>,
    challenge: Option<&'static str>,
    mount: Option<&'static str>,
}

impl PlanePort for Mounted {
    fn route_admission(&self, route: u32) -> Option<(u32, u32, u32, &str)> {
        use busbar_plugin_abi::plane::{CALLERS_SHARED, MONEY_NONE, MONEY_UNIT, SCOPE_NONE};
        // The public route moves no money; the credential routes open a unit.
        let money = if route == PUBLIC_ROUTE {
            MONEY_NONE
        } else {
            MONEY_UNIT
        };
        Some((SCOPE_NONE, money, CALLERS_SHARED, ""))
    }
    // A route that never answers 401 (the public one) states no challenge: core refuses one there.
    fn route_challenge(&self, route: u32) -> Option<&str> {
        self.challenge.filter(|_| route != PUBLIC_ROUTE)
    }
    fn mount(&self) -> Option<&str> {
        self.mount
    }
    fn routes(&self) -> &[RouteInfo] {
        &self.routes
    }
    fn dialects(&self) -> &[Box<str>] {
        &[]
    }
    fn usage_classes(&self) -> &[UsageClass] {
        &[]
    }
    fn usage_shared(&self) -> (Arc<[UsageClass]>, Arc<[Box<str>]>) {
        Default::default()
    }
    fn facts(&self) -> u64 {
        0
    }
    fn tick_s(&self) -> Option<u64> {
        None
    }
    fn admin_openapi(&self) -> Option<&str> {
        None
    }
    fn charge(&self, _: FaultReason) {}
    fn resource_facts(
        &self,
        _: u32,
        _: &PlaneIn<'_>,
        _: &[u8],
        _: usize,
    ) -> Result<Vec<u8>, PortError> {
        Err(refused())
    }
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
        _: u32,
        _: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
        Box::pin(async { Err(refused()) })
    }
}

struct NoIntents;

impl IntentHost for NoIntents {
    fn lookup<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u32,
        _: &'a [u8],
        _: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn store<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u64,
        _: &'a [u8],
        _: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn commit<'a>(
        &'a self,
        _: Scope,
        _: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
}

fn route(route: u32, auth: u32, pattern: &str) -> RouteInfo {
    RouteInfo {
        route,
        methods: METHOD_POST,
        flags: 0,
        auth,
        pattern: pattern.into(),
        cred_header: None,
        resource_kinds: Default::default(),
    }
}

/// The fake plane's shape: a credential route under the mount, one beside it (a service path), and a public
/// route, all of one instance.
fn routes() -> Vec<RouteInfo> {
    vec![
        route(1, AUTH_PRINCIPAL, "/example/agents/{agent_id}"),
        route(2, AUTH_PRINCIPAL, "/alpha.v1.Service/{*method}"),
        route(PUBLIC_ROUTE, AUTH_PUBLIC, "/.well-known/card.json"),
    ]
}

fn driver(challenge: Option<&'static str>, mount: Option<&'static str>) -> PortDriver {
    PortDriver::new(
        Arc::new(Mounted {
            routes: routes(),
            challenge,
            mount,
        }),
        Arc::new(KernelServices::new()),
        Caller::for_test(
            "plane-mounted".into(),
            busbar_contract::kinds::codes::KindCode::Plane,
        ),
        Arc::new(busbar_kernel::refusal::CoreRefusals::new()),
        &|_| None,
    )
    .expect("the stated routes mount")
}

/// The seat `min3_boot` composes for the plane: the audience it is bound to by [`seat_audience`].
fn seat(driver: PortDriver, public_url: Option<&str>, written: Option<&str>) -> PortSeat {
    let audience = seat_audience(written, driver.port().mount(), driver.routes(), public_url)
        .expect("the seat's audience");
    PortSeat {
        public_url: public_url.map(Into::into),
        image: Arc::new(
            busbar_kernel::plane_driver::image_identity::PlaneImageIdentity::new(
                "plane-mounted".into(),
                None,
            )
            .expect("the plane image identity"),
        ),
        instance: "plane-mounted".into(),
        lane: PortSeat::instance_lane("plane-mounted"),
        request_routes: Arc::new(
            busbar_kernel::plane_driver::request_admission::RequestRoutes::new(
                "plane-mounted",
                None,
                None,
                None,
            )
            .expect("the seat's request routes"),
        ),
        channel_budget: busbar_kernel::channels::budget::ChannelBudget::new().instance(),
        driver: Arc::new(driver),
        audience,
        intents: Arc::new(NoIntents),
        who: Namespace {
            plugin: Arc::from("plane-mounted"),
            name: Arc::from("plane-mounted"),
            instance: 31,
            slot: 1,
        },
        upstream: None,
        carrier: None,
    }
}

/// The plane states its mount and no challenge: its seat is bound to `<public_url><mount>`, whatever the
/// plane is called and wherever its other routes sit. The operator's written audience still wins.
#[test]
fn a_stated_mount_binds_the_seat_to_its_resource_without_a_challenge() {
    for public_url in [PUBLIC_URL, "https://gw.example/"] {
        let driver = driver(None, Some(MOUNT));
        assert_eq!(
            seat_audience(
                None,
                driver.port().mount(),
                driver.routes(),
                Some(public_url)
            )
            .unwrap(),
            Some(RESOURCE.to_owned()),
            "{public_url}"
        );
    }
    let driver = driver(None, Some(MOUNT));
    assert_eq!(
        seat_audience(
            Some("https://gw.example/agents-prod"),
            driver.port().mount(),
            driver.routes(),
            Some(PUBLIC_URL)
        )
        .unwrap()
        .as_deref(),
        Some("https://gw.example/agents-prod"),
        "the operator's written audience binds the seat"
    );
    // No public URL: no resource can be named (the credential routes are then not mounted, below).
    assert_eq!(
        seat_audience(None, driver.port().mount(), driver.routes(), None).unwrap(),
        None
    );
    // A plane that states neither a mount nor a challenge states no resource.
    let unmounted = self::driver(None, None);
    assert_eq!(
        seat_audience(
            None,
            unmounted.port().mount(),
            unmounted.routes(),
            Some(PUBLIC_URL)
        )
        .unwrap(),
        None
    );
}

/// A route challenge naming the mount's own resource agrees with it; one naming another resource refuses
/// the instance (one seat, one audience), never serves one of them unbound.
#[test]
fn a_challenge_naming_another_resource_than_the_mount_refuses_the_instance() {
    let same = driver(
        Some("Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource/example\""),
        Some(MOUNT),
    );
    assert_eq!(
        seat_audience(None, same.port().mount(), same.routes(), Some(PUBLIC_URL)).unwrap(),
        Some(RESOURCE.to_owned())
    );
    let other = driver(
        Some("Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource/plane-b\""),
        Some(MOUNT),
    );
    assert!(
        seat_audience(None, other.port().mount(), other.routes(), Some(PUBLIC_URL)).is_err(),
        "two resources for one seat refuse the instance"
    );
}

/// Bound to its resource, every route of the mounted plane is mounted. With no public URL (so no resource),
/// a route that reads a caller's credential is not mounted under a chain that reads one; the public route
/// still is, and a chain that never reads a credential (`[anonymous]` alone) mounts them all.
#[tokio::test]
async fn a_credential_route_of_a_mounted_plane_is_never_served_unbound() {
    let app = crate::root::min3_auth::tests::physical_app().await;
    let bound = seat(driver(None, Some(MOUNT)), Some(PUBLIC_URL), None);
    assert_eq!(bound.audience.as_deref(), Some(RESOURCE));
    for mounted in &bound.driver.routes().data {
        assert_eq!(
            NativeDataRoute::admits(&app, &bound, mounted, false),
            Ok(()),
            "route {} of the bound plane is mounted",
            mounted.route
        );
    }
    let unbound = seat(driver(None, Some(MOUNT)), None, None);
    assert_eq!(unbound.audience, None);
    for mounted in &unbound.driver.routes().data {
        let admitted = NativeDataRoute::admits(&app, &unbound, mounted, false);
        if mounted.route == PUBLIC_ROUTE {
            assert_eq!(admitted, Ok(()), "the public route reads no credential");
        } else {
            assert!(
                admitted.is_err(),
                "route {} reads a credential and has no resource to bind it to",
                mounted.route
            );
        }
        assert_eq!(
            NativeDataRoute::admits(&app, &unbound, mounted, true),
            Ok(()),
            "an open chain reads no credential (route {})",
            mounted.route
        );
    }
    // The operator's written audience binds it without a public URL.
    let written = seat(driver(None, Some(MOUNT)), None, Some(RESOURCE));
    for mounted in &written.driver.routes().data {
        assert_eq!(
            NativeDataRoute::admits(&app, &written, mounted, false),
            Ok(())
        );
    }
}

/// The data path refuses a route whose effective auth (the operator's choice) is not the route's own
/// (`NativeDataRoute::admits`, kernel auth/native_data.rs:319): it is not mounted, never served under
/// a class set its plane did not declare. The same route with `effective == auth` is mounted.
#[tokio::test]
async fn a_route_whose_effective_auth_is_not_its_own_is_not_mounted() {
    let app = crate::root::min3_auth::tests::physical_app().await;
    let bound = seat(driver(None, Some(MOUNT)), Some(PUBLIC_URL), None);
    let own = bound
        .driver
        .routes()
        .data
        .iter()
        .find(|mounted| mounted.auth == AUTH_PRINCIPAL)
        .expect("a principal route")
        .clone();
    assert_eq!(own.effective, own.auth);
    assert_eq!(NativeDataRoute::admits(&app, &bound, &own, false), Ok(()));
    let mut changed = own;
    changed.effective = AUTH_PUBLIC;
    assert_eq!(
        NativeDataRoute::admits(&app, &bound, &changed, false),
        Err("the operator's auth choice for this route is not the route's own")
    );
}

/// CORE-SERVE-PRM: the resource a stated mount binds the seat to has its RFC 9728 document served by
/// core, public, at `/.well-known/oauth-protected-resource<mount>`, with no route of the plane's for
/// it; core's issuer is named only where a credential route of the seat is bound under `keys`. With no
/// public URL there is no resource, so no document.
#[tokio::test]
async fn core_publishes_the_metadata_document_of_a_stated_mount() {
    use crate::root::resource_metadata_mount::{published, route_lines, Published};
    use busbar_contract::route::{RouteAuth, RouteMethod};
    const METADATA: &str = "/.well-known/oauth-protected-resource/example";

    let app = crate::root::min3_auth::tests::physical_app().await;
    let served = crate::root::serve::Served {
        ports: vec![seat(driver(None, Some(MOUNT)), Some(PUBLIC_URL), None)],
        ..Default::default()
    };
    assert_eq!(
        route_lines(&served.ports),
        [(METADATA.to_owned(), RouteMethod::Get, RouteAuth::None)]
    );
    assert!(
        crate::root::min3_listener_plan::core_lines(&app, &served).contains(&(
            METADATA.to_owned(),
            RouteMethod::Get,
            RouteAuth::None
        )),
        "the data listener declares it"
    );
    assert_eq!(
        published(&served.ports, &|_, route| route == 1),
        std::collections::BTreeMap::from([(
            METADATA.to_owned(),
            Published {
                resource: RESOURCE.to_owned(),
                issued: true,
            }
        )]),
        "a credential route under `keys`: core's issuer mints for the resource"
    );
    assert!(
        !published(&served.ports, &|_, route| route == PUBLIC_ROUTE)[METADATA].issued,
        "the public route reads no credential: `keys` there names no issuer"
    );

    let unbound = crate::root::serve::Served {
        ports: vec![seat(driver(None, Some(MOUNT)), None, None)],
        ..Default::default()
    };
    assert!(
        route_lines(&unbound.ports).is_empty(),
        "no public URL, no resource"
    );
}
