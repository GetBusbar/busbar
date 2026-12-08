// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The HTTP mount of the MIN-3 plane instances (PLANE-DRIVER.md slice 9, PLANE-BOOT-MOUNT, PLANE-SERVICES). Every
//! data route a plane declares (`PortRoutes.data`, slice 8) becomes one [`PlaneRouteSpec`] per HTTP verb of its
//! method mask; the handler turns the request into a [`ServeIn`] and runs [`PortDriver::serve`] (admission, the whole
//! session, the books) on its own task. The session hands the client's items to a sink as the plane writes them: the
//! first head decides the response and the body follows it piece by piece (a reply is no longer joined into one body); a
//! request the session answered without a head (an admission refusal, a plane that wrote nothing) is one buffered
//! response.
//!
//! - ROUTE_CATALOG routes are mounted like any data route; the principal's member list is handed to the
//!   plane's `render(RENDER_CATALOG)` (`ServeIn`'s catalog names, core's `catalog_names`). A request with no governance
//!   context lists nothing (fail closed), never every member.
//! - A route the data chain does not gate (OPTIONAL, or PRINCIPAL beside TICKET) takes the principal its credential
//!   names, as the native chain resolved it before the plane saw a byte ([`seen_of`]; the mount runs no chain of
//!   its own): an anonymous request stays anonymous and a credential nothing resolved is a refusal of the route's
//!   class.
//! - SIGNED_INGRESS admits nothing here: a signed route is verified only by its bound auth instance on the native
//!   path (D6), before the plane sees a byte; core keeps no signature scheme of its own.
//! - ROUTE_ADMIN is served on the admin listener, not here (`port_admin`, installed at boot).
//!
//! - ROUTE_UPGRADE (§12.27) is sealed as a line of its plane ([`guest_lines`]) and served by the native listener:
//!   the route's auth chain first, then [`upgrade_step`]: 400 for a request that does not ask to switch to a word
//!   the listener's upgrade transport declares (D_UPGRADE_WORD), 501 when no admitted instance declares one, else
//!   the hand-over seam ([`UpgradeStep::HandOver`]), whose adopter is linked with that transport (E9b). Core's refusal comes before the plane's `request`, which
//!   is never called for it; the plane only renders it.
//!
//! A request is not a billed unit on this path yet (`unit: None`: audit rows only), and a FORWARD walks only when
//! the seat carries a `PortEgress` (`PortSeat::upstream`).

use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_contract::route::{METHOD_DELETE, METHOD_GET, METHOD_PATCH, METHOD_POST, METHOD_PUT};
use busbar_kernel::governance::{GovCtx, LimitBlocked};
use busbar_kernel::plane_driver::dispatch::LaneQualifier;
use busbar_kernel::plane_driver::port::{
    HttpHead, HttpIn, PortSeat, ServeError, ServeIn, Served, Unit,
};
use busbar_kernel::plane_driver::port_admin;
use busbar_kernel::plane_driver::port_admission::{AdmittedUnit, Pending};
use busbar_kernel::plane_driver::port_auth::{self, Credentials, Presented, Principal, Subject};
use busbar_kernel::plane_driver::port_billing::{end_of, PortBilling};
use busbar_kernel::plane_driver::port_routes::Mounted;
use busbar_kernel::plane_driver::port_session::{ClientSink, ToClient};
use busbar_kernel::plane_driver::request_admission::RequestAllocation;
use busbar_kernel::plane_driver::{HeadFields, NativeAdmissionError};
use busbar_kernel::plane_routes::{PlaneReqCtx, PlaneResponse, PlaneRouteFuture, PlaneRouteSpec};
use busbar_kernel::state::{App, AppHandle};
use busbar_plugin_sdk::fail::refused::R_BAD_CREDENTIAL;
use busbar_ports::plane::route_who;
use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};

/// The request ids this mount hands the planes: unique inside the process, never zero.
static REQUEST_IDS: AtomicU64 = AtomicU64::new(1);

/// The HTTP verbs of a route's method mask (`method_bit`): the five a route can be mounted on.
pub(crate) fn methods_of(mask: u32) -> Vec<RouteMethod> {
    [
        (METHOD_GET, RouteMethod::Get),
        (METHOD_POST, RouteMethod::Post),
        (METHOD_PUT, RouteMethod::Put),
        (METHOD_PATCH, RouteMethod::Patch),
        (METHOD_DELETE, RouteMethod::Delete),
    ]
    .into_iter()
    .filter(|(bit, _)| mask & bit != 0)
    .map(|(_, method)| method)
    .collect()
}

/// What the data listener enforces before the handler runs. Only a route that is `route_who::PRINCIPAL` and nothing else
/// needs the data auth chain's verdict; every other class set is classified per request by core's admission
/// (§12.11), which the chain must not pre-empt (a ticket is not a client token).
pub(crate) fn auth_of(effective: u32) -> RouteAuth {
    if effective == route_who::PRINCIPAL {
        RouteAuth::Key
    } else {
        RouteAuth::None
    }
}

/// The auth points a native line offers: the head, and the head with its body (what a transport
/// that states no offer of its own has always offered).
pub(crate) const LINE_OFFERED: busbar_contract::route::AuthPoints =
    busbar_contract::route::AuthPoints(
        busbar_contract::route::POINT_HEAD | busbar_contract::route::POINT_HEAD_BODY,
    );

/// The routes whose effective chain is not the data chain (§12.11), by plane instance and route id:
/// `Some(chain)`, or `None` for a route that is not served (not mounted at all). Resolved once per
/// candidate, kept by the listener plan's assembly only.
pub(crate) type RouteChains =
    std::collections::BTreeMap<String, std::collections::BTreeMap<u32, Option<OwnChain>>>;

/// A route's own effective chain: its opened instances (the guest line's chain entries) and the
/// built-in members it names (`keys`), which name no opened instance and so are never a guest
/// line's entry, but are bound into the route's data chain exactly as the data chain's are.
#[derive(Debug, Default)]
pub(crate) struct OwnChain {
    pub(crate) entries: Vec<super::serve::ChainAuth>,
    pub(crate) built_in: Vec<String>,
}

/// One listing path more than one plane declares (`ROUTE_CATALOG` on one path, one verb set, one
/// caller class, one credential carrier, one chain): the plane whose line the request is sealed on,
/// then the other declaring planes, each by (instance, route id), in the order the listing is
/// arbitrated ([`guest_lines`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SharedListing {
    pub(crate) declarers: Vec<(String, u32)>,
}

/// Every listing path more than one plane declares on one listener.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SharedListings(Vec<SharedListing>);

impl SharedListings {
    /// The listing sealed on (`instance`, `route`)'s line, when other planes declare it too.
    pub(crate) fn sealed_on(&self, instance: &str, route: u32) -> Option<&SharedListing> {
        self.0.iter().find(|shared| {
            shared
                .declarers
                .first()
                .is_some_and(|(i, r)| i == instance && *r == route)
        })
    }

    /// Whether (`instance`, `route`) is served on another plane's line of the same listing: it has
    /// no line, mount or refusal of its own.
    pub(crate) fn rides(&self, instance: &str, route: u32) -> bool {
        self.0.iter().any(|shared| {
            shared
                .declarers
                .iter()
                .skip(1)
                .any(|(i, r)| i == instance && *r == route)
        })
    }
}

/// Whether `route`'s record walks the kind core's own table is judged under
/// (`endpoints::core_table_kind()`): the declarer of a shared listing that core's own table lists for.
fn walks_core_table(route: &Mounted) -> bool {
    route.record.scope.walk.as_deref() == Some(busbar_kernel::endpoints::core_table_kind())
}

/// The same native route table admitted by the driver seals physical listener claims. The
/// route id is the renderer's native selector; native render has no legacy wire-format number.
/// A route in `route_chains` runs its own effective chain; every other one runs `chain`.
///
/// A listing (`ROUTE_CATALOG`) that more than one plane declares on one path, under one verb set,
/// caller class, credential carrier and chain, is sealed as ONE line: its first declarer's, the
/// plane walking the kind core's own table lists first ([`walks_core_table`], the listing core
/// served before any other plane declared the path), then the order the planes were opened. The
/// request is arbitrated between the declarers when it is served
/// (`listener_native_unbilled::listing`). Two such routes that differ in any of those are two lines
/// and the guest list refuses them as it refuses any two claimants on one path.
pub(crate) fn guest_lines(
    seats: &[PortSeat],
    chain: &[super::serve::ChainAuth],
    route_chains: &RouteChains,
) -> (Vec<busbar_kernel::guest::Line>, SharedListings) {
    let built = plane_lines(seats, chain, route_chains);
    let mut ride = vec![false; built.len()];
    let mut shared = Vec::new();
    for (i, (line, first)) in built.iter().enumerate() {
        let Some(first) = first else {
            continue;
        };
        if ride[i] {
            continue;
        }
        let mut group: Vec<usize> = vec![i];
        for (j, (other, listing)) in built.iter().enumerate().skip(i + 1) {
            let Some(listing) = listing else {
                continue;
            };
            let same = !ride[j]
                && other.claimant != line.claimant
                && other.route.methods == line.route.methods
                && other.route.path_form == line.route.path_form
                && other.route.path == line.route.path
                && other.auth == line.auth
                && listing.mounted.effective == first.mounted.effective
                && listing.own_chain == first.own_chain;
            if same && !group.iter().any(|k| built[*k].0.claimant == other.claimant) {
                group.push(j);
            }
        }
        if group.len() < 2 {
            continue;
        }
        // The plane walking core's own table's kind first, then the order the planes were opened.
        group.sort_by_key(|k| {
            !built[*k]
                .1
                .as_ref()
                .is_some_and(|listing| walks_core_table(listing.mounted))
        });
        for k in &group[1..] {
            ride[*k] = true;
        }
        shared.push(SharedListing {
            declarers: group
                .iter()
                .filter_map(|k| {
                    let (line, _) = &built[*k];
                    let busbar_kernel::guest::Claimant::Plane(instance) = &line.claimant else {
                        return None;
                    };
                    Some((instance.clone(), line.route.rung))
                })
                .collect(),
        });
    }
    let lines = built
        .into_iter()
        .zip(ride)
        .filter(|(_, rides)| !rides)
        .map(|((line, _), _)| line)
        .collect();
    (lines, SharedListings(shared))
}

/// Every served data and upgrade route of `seats` as its line, with its mount when it is a listing.
fn plane_lines<'s>(
    seats: &'s [PortSeat],
    chain: &[super::serve::ChainAuth],
    route_chains: &RouteChains,
) -> Vec<(busbar_kernel::guest::Line, Option<Listing<'s>>)> {
    use busbar_contract::route::{method_bit, PATH_EXACT, PATH_PATTERN};
    use busbar_kernel::guest::{Claimant, Line, LineAuth, Route};
    seats
        .iter()
        .flat_map(|seat| {
            let routes = seat.driver.routes();
            let own = route_chains.get(&seat.instance);
            // A ROUTE_UPGRADE route (§12.27) is sealed like a data route: its head is matched,
            // authenticated and answered by the native listener (`listener_native_upgrade.rs`).
            routes
                .data
                .iter()
                .chain(&routes.upgrade)
                .filter_map(move |route| {
                    // A route that is not served is not mounted (§12.11 as ruled).
                    let (chain, own_chain) = match own.and_then(|own| own.get(&route.route)) {
                        Some(None) => return None,
                        Some(Some(own)) => (own.entries.as_slice(), true),
                        None => (chain, false),
                    };
                    // A signed route's line names its own chain (the readers of its signature
                    // header): that chain is its signature verifier, bound by the listener plan
                    // as a `NativeSignedRoute`. It never names the data chain: a signed route
                    // with no chain of its own is not mounted at all.
                    let signed = own_chain && route.effective == route_who::SIGNED_INGRESS;
                    let methods = methods_of(route.methods)
                        .into_iter()
                        .fold(0, |mask, method| mask | method_bit(method.as_str()));
                    let listing = route.catalog.then(|| Listing {
                        mounted: route,
                        own_chain: own_chain
                            .then(|| chain.iter().map(|(name, _)| name.clone()).collect()),
                    });
                    let line = Line {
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
                        claimant: Claimant::Plane(seat.instance.clone()),
                        auth: if auth_of(route.effective) == RouteAuth::Key || signed {
                            super::serve::chain_auth(chain)
                        } else {
                            LineAuth::None
                        },
                        upgrade: None,
                        offered: LINE_OFFERED,
                    };
                    (methods != 0).then_some((line, listing))
                })
        })
        .collect()
}

/// What a listing's line is compared by beside the line itself: its mount, and the chain it runs
/// when it is its own (`None`: the data chain).
struct Listing<'s> {
    mounted: &'s Mounted,
    own_chain: Option<Vec<String>>,
}

/// The credential the request carries: the `Authorization: Bearer` token. A route has no credential header of its
/// own (its carriers are its bound auth instances' D_CARRIER).
pub(crate) fn bearer_of(headers: &HeaderMap) -> Option<String> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = auth.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim().to_owned())
}

fn with_head(status: u16, fields: HeadFields, body: Body) -> PlaneResponse {
    let mut response = PlaneResponse::new(body);
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    for (name, value) in fields {
        // The value's own allocation becomes the header value (checked as `from_bytes` checks
        // it): the head's values are handed to the response, not copied into it.
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(&name),
            HeaderValue::from_maybe_shared(Bytes::from(value)),
        ) {
            response.headers_mut().append(name, value);
        }
    }
    response
}

fn response_of(items: Vec<ToClient>) -> PlaneResponse {
    let (status, fields, body) = port_admin::joined(items);
    with_head(status, fields, Body::from(body))
}

/// Unitless rendering has only the selected route and core's refusal. It cannot open billing,
/// authenticate, consume replay, or obtain an invocation's effect authority.
pub(crate) fn render_kernel_refusal(
    seat: &PortSeat,
    route: u32,
    method: &str,
    target: &str,
    refusal: busbar_kernel::refusal::ClientRefusal,
) -> PlaneResponse {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let http = HttpIn::new(
        HttpHead::Text {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers: Vec::new(),
        },
        Bytes::new(),
        REQUEST_IDS.fetch_add(1, Ordering::Relaxed),
    );
    match seat.driver.render_refusal_now(route, &http, &refusal) {
        Ok(items) => response_of(items),
        Err(_) => response_of(port_auth::plain_refusal(&refusal)),
    }
}

pub(crate) fn refusal_specs(
    seats: &[PortSeat],
    listings: &SharedListings,
) -> Vec<busbar_kernel::plane_routes::PlaneRefusalSpec> {
    use busbar_kernel::plane_routes::{DoorRouteId, PlaneRefusalSpec};
    let mut out = Vec::new();
    for seat in seats {
        for route in &seat.driver.routes().data {
            // A listing served on another plane's line is refused in that plane's words alone.
            if auth_of(route.effective) != RouteAuth::Key
                || listings.rides(&seat.instance, route.route)
            {
                continue;
            }
            for method in methods_of(route.methods) {
                let seat = seat.clone();
                let id = route.route;
                out.push(PlaneRefusalSpec {
                    route: DoorRouteId {
                        path: route.pattern.to_string(),
                        method,
                    },
                    ticket_prefix: None,
                    signed_ingress: Arc::from([]),
                    refuse: Arc::new(move |reason, target| {
                        let refusal = super::native_refusals::client(
                            reason,
                            busbar_kernel::plane_driver::refusal_status(reason) as u16,
                            reason.as_str(),
                        );
                        render_kernel_refusal(&seat, id, method.as_str(), target, refusal)
                    }),
                });
            }
        }
    }
    out
}

fn failed(status: StatusCode) -> PlaneResponse {
    let mut response = PlaneResponse::new(Body::empty());
    *response.status_mut() = status;
    response
}

/// The request as the plane is served it: its parts move in (the header map leaves `ctx`, which reads none after this).
fn http_in(ctx: &mut PlaneReqCtx) -> HttpIn {
    HttpIn::new(
        HttpHead::Parts {
            method: ctx.method.as_str(),
            uri: ctx.uri.clone(),
            headers: std::mem::take(&mut ctx.headers),
        },
        ctx.body.clone(),
        REQUEST_IDS.fetch_add(1, Ordering::Relaxed),
    )
}

/// A poll borrows the caller's output batch. Taking an item moves it immediately. Returning
/// from the poll compacts the untouched suffix once, including on backpressure or unwinding.
pub(super) struct ClientBatch<'a> {
    items: &'a mut Vec<ToClient>,
    taken: usize,
}

impl<'a> ClientBatch<'a> {
    pub(super) fn new(items: &'a mut Vec<ToClient>) -> Self {
        Self { items, taken: 0 }
    }

    pub(super) fn front(&self) -> Option<&ToClient> {
        self.items.get(self.taken)
    }

    /// Take the item just inspected by `front`. The empty placeholder stays behind the cursor.
    pub(super) fn take_front(&mut self) -> ToClient {
        let item = std::mem::replace(&mut self.items[self.taken], ToClient::End);
        self.taken += 1;
        item
    }
}

impl Drop for ClientBatch<'_> {
    fn drop(&mut self) {
        if self.taken != 0 {
            drop(self.items.drain(..self.taken));
        }
    }
}

/// The client's end of a streamed reply: the plane's first head decides the response, every later body or
/// message item feeds its body as it is written. Trailers and the end mark carry nothing on HTTP/1.
///
/// The body is a window of one (P-05, #392): a one-slot channel whose room the session's own task polls for
/// (`poll_reserve`), so at most one item the client has not read is held here; past it the session's write is
/// `Pending` until the response body took that item, and the items not yet taken stay the session's. Nothing
/// blocks a worker thread, and a client that stops reading cannot make core retain an upstream's whole stream.
struct Pipe {
    head: Option<oneshot::Sender<(u16, HeadFields)>>,
    body: Option<tokio_util::sync::PollSender<Bytes>>,
}

impl Pipe {
    /// Takes `items` from the front as the body has room ([`ClientSink::poll_items`]). A body item before the
    /// head has no response to carry it, and a client that went away (its head or body dropped) wants nothing
    /// more: both are `Ready(false)`.
    fn poll_items(
        &mut self,
        cx: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        use std::task::Poll;
        let mut items = ClientBatch::new(items);
        while let Some(next) = items.front() {
            let carries = matches!(
                next,
                ToClient::Body(bytes) | ToClient::Msg { bytes, .. } if !bytes.is_empty()
            );
            if carries {
                if self.head.is_some() {
                    self.body = None;
                    return Poll::Ready(false);
                }
                let Some(body) = self.body.as_mut() else {
                    return Poll::Ready(false);
                };
                match body.poll_reserve(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(_)) => {
                        self.body = None;
                        return Poll::Ready(false);
                    }
                    Poll::Ready(Ok(())) => {}
                }
            }
            match items.take_front() {
                ToClient::Head { status, fields } => {
                    if let Some(sender) = self.head.take() {
                        if sender.send((status, fields)).is_err() {
                            self.body = None;
                            return Poll::Ready(false);
                        }
                    }
                }
                ToClient::Body(bytes) | ToClient::Msg { bytes, .. } => {
                    if bytes.is_empty() {
                        continue;
                    }
                    let sent = self
                        .body
                        .as_mut()
                        .is_some_and(|body| body.send_item(Bytes::from(bytes)).is_ok());
                    if !sent {
                        self.body = None;
                        return Poll::Ready(false);
                    }
                }
                ToClient::Trailers(_) | ToClient::End => {}
            }
        }
        Poll::Ready(true)
    }
}

/// The response body of a streamed reply: what the plane writes, as it writes it, until the session ends (its
/// sink drops) or the client goes away (this body drops, and the session's next write is told to stop).
struct PipeBody(mpsc::Receiver<Bytes>);

impl http_body::Body for PipeBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|bytes| bytes.map(|bytes| Ok(http_body::Frame::data(bytes))))
    }
}

/// How a request that was not streamed ended: the refusal's items, or the items the session collected.
fn finished(done: Result<Result<Served, ServeError>, tokio::task::JoinError>) -> PlaneResponse {
    match done {
        Ok(Ok(Served::Refused(refused))) => response_of(refused.items),
        Ok(Ok(Served::Ran(ran))) => response_of(ran.client),
        Ok(Err(error)) => {
            tracing::warn!(?error, "a plane request failed");
            failed(StatusCode::BAD_GATEWAY)
        }
        Err(_) => failed(StatusCode::BAD_GATEWAY),
    }
}

/// What the credential of a request named, for a route the data chain does not gate.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// No credential, or an open chain: the identity is empty.
    Anonymous,
    /// The chain identified it: its principal, moved out of the verdict (the subject is its id).
    Verified(busbar_contract::auth::Principal),
    /// A credential the chain (or the governance binding) refused.
    Rejected,
}

/// The principal the route is handed (BA-F-9: one Authenticate implementation). It is only what the native chain
/// resolved before the plane saw a byte (`resolved`); the mount runs no chain of its own. No credential presented,
/// or an open chain, is anonymous; a presented credential the native chain did not resolve is refused, never
/// downgraded to anonymous.
pub(crate) fn seen_of(
    resolved: Option<busbar_contract::auth::Principal>,
    presented: bool,
    open: bool,
) -> Seen {
    match resolved {
        Some(principal) => Seen::Verified(principal),
        None if !presented || open => Seen::Anonymous,
        None => Seen::Rejected,
    }
}

/// Whether the mount resolves the credential itself: the route is not gated by the data chain (`auth_of`) and its
/// class set can take a principal (OPTIONAL, or a PRINCIPAL per-request pick beside TICKET or OPTIONAL).
pub(crate) fn resolves_credential(effective: u32) -> bool {
    effective != route_who::PRINCIPAL
        && effective & (route_who::PRINCIPAL | route_who::OPTIONAL) != 0
}

fn app_of(engine: &Arc<dyn std::any::Any + Send + Sync>) -> Option<Arc<App>> {
    match Arc::clone(engine).downcast::<App>() {
        Ok(app) => Some(app),
        Err(engine) => Some(engine.downcast::<AppHandle>().ok()?.load()),
    }
}

/// The member names a ROUTE_CATALOG route lists: the governed principal's view of the request's engine
/// snapshot. A request that carries no governance context lists nothing.
fn members_of(engine: &Arc<dyn std::any::Any + Send + Sync>, gov: Option<&GovCtx>) -> Vec<String> {
    let (Some(app), Some(gov)) = (app_of(engine), gov) else {
        return Vec::new();
    };
    busbar_kernel::endpoints::catalog_names(&app, gov, &LaneQualifier::default())
}

/// A request the governance book refused to admit: the status its limit maps to, the wait it names (if any).
#[cfg(test)]
pub(crate) fn blocked_response(blocked: &LimitBlocked) -> PlaneResponse {
    let (refusal, retry_after) = blocked_client(blocked);
    let mut response = response_of(port_auth::plain_refusal(&refusal));
    retry_header(&mut response, retry_after);
    response
}

pub(crate) fn blocked_client(
    blocked: &LimitBlocked,
) -> (busbar_kernel::refusal::ClientRefusal, Option<u64>) {
    use busbar_contract::caps::ReasonCode;
    let (status, _, message, retry_after) = busbar_kernel::ingress::limit_refusal("", blocked);
    let reason = match blocked {
        LimitBlocked::Limit {
            metric: "budget", ..
        } => ReasonCode::OverBudget,
        LimitBlocked::Limit {
            metric: "unpriced_class",
            ..
        } => ReasonCode::Unpriced,
        LimitBlocked::Limit { .. } => ReasonCode::RateLimited,
        LimitBlocked::Disabled(_) => ReasonCode::GroupFrozen,
        // v1.5.5 `MissingGroup` (ingress/mod.rs:299-310): the protocol's quota answer
        // (`insufficient_quota`), as a spent budget is, in its own words naming the group.
        LimitBlocked::MissingGroup(_) => ReasonCode::OverBudget,
        // An unreadable accounting store is an outage: the documented unavailable answer
        // (503 `durability_unavailable`), never a quota fact.
        LimitBlocked::AccountingUnavailable => ReasonCode::DurabilityUnavailable,
        LimitBlocked::Draining => ReasonCode::Drain,
    };
    (
        super::native_refusals::client(reason, status.as_u16(), message),
        retry_after,
    )
}

/// THE UNIT ID IS THE REQUEST ID (ADMIN-API-1.6 §3.4 C5): a data-plane answer, whole, streamed or
/// refused, carries `x-request-id` = the node-qualified id its unit's sealed record carries
/// (`Node::unit_id`), one value: an `x-request-id` a plane forwarded from its upstream is replaced,
/// never kept beside it. A request that opened no unit (`None`) is stamped with nothing.
pub(crate) fn stamp_request_id(headers: &mut HeaderMap, unit: Option<busbar_kernel_audit::UnitId>) {
    let Some(unit) = unit else {
        return;
    };
    if let Ok(value) = HeaderValue::from_str(&unit.to_string()) {
        headers.insert(HeaderName::from_static("x-request-id"), value);
    }
}

/// `telemetry.response_headers.route_policy` (UD-34), set once at boot (restart-to-apply, as
/// `server_timing`): unset or `false` = no request keeps a route step and none is stamped.
static ROUTE_HEADERS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Set once at boot from `telemetry.response_headers.route_policy` (the 1.5.5
/// `advanced.response_headers.route_policy`, moved there at load). Default off: the two headers
/// fingerprint the deployment, as in 1.5.5.
pub fn configure_route_headers(enabled: bool) {
    let _ = ROUTE_HEADERS.set(enabled);
}

/// What one request keeps of its walk's route step for the route headers, made only when they are
/// configured on: `None` while the request has not reached Route, so a refusal before it (or an
/// answer its plane gave alone) names nothing.
pub(crate) fn route_seen() -> Option<Arc<RouteSeen>> {
    ROUTE_HEADERS
        .get()
        .copied()
        .unwrap_or(false)
        .then(|| Arc::new(RouteSeen::default()))
}

/// The route step one request's walk took (`ClientSink::routed`): `None` = Route was not reached;
/// `Some(None)` = the walk ran and no member is answering (none yet, the last one failed, or none
/// was left); `Some(Some(member))` = the member whose answer the plane is being fed, by its
/// operator name.
#[derive(Default)]
pub(crate) struct RouteSeen(Mutex<Option<Option<Box<str>>>>);

impl RouteSeen {
    pub(crate) fn routed(&self, member: Option<&str>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(member.map(Box::from));
    }
}

/// A request's client side that also keeps its walk's route step in `seen`; every item and the
/// caller's messages are the inner side's.
struct Seeing {
    inner: Arc<dyn ClientSink>,
    seen: Arc<RouteSeen>,
}

impl ClientSink for Seeing {
    fn ending(
        &self,
    ) -> Option<
        tokio::sync::watch::Receiver<
            Option<busbar_kernel::plane_driver::port_session::SessionEnding>,
        >,
    > {
        self.inner.ending()
    }

    fn poll_items(
        &self,
        cx: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        self.inner.poll_items(cx, items)
    }

    fn messages(&self) -> Option<&busbar_kernel::plane_driver::port_duplex::ClientMessages> {
        self.inner.messages()
    }

    fn routed(&self, member: Option<&str>) {
        self.seen.routed(member);
    }

    fn cut(&self) -> Option<tokio_util::sync::CancellationToken> {
        self.inner.cut()
    }
}

/// `client`, keeping the walk's route step in `seen` when the route headers are on (`Some`);
/// unchanged when they are off.
pub(crate) fn seeing(
    client: Arc<dyn ClientSink>,
    seen: Option<&Arc<RouteSeen>>,
) -> Arc<dyn ClientSink> {
    match seen {
        Some(seen) => Arc::new(Seeing {
            inner: client,
            seen: Arc::clone(seen),
        }),
        None => client,
    }
}

/// THE ROUTE HEADERS (UD-34, opt-in): an answer whose request reached core's Route step carries
/// `x-busbar-route-policy` = the id of the mounted route that served it (decimal), and, when a member
/// answered, `x-busbar-route-target` = that member's name as the operator wrote it. Never a URL,
/// host, address, credential or key id. Core's values replace any the plane or its upstream wrote
/// under those names. No `seen` (the headers are off) or a request that never reached Route: the
/// answer is left as it is.
pub(crate) fn stamp_route(headers: &mut HeaderMap, route: u32, seen: Option<&RouteSeen>) {
    let Some(seen) = seen else {
        return;
    };
    let step = seen.0.lock().unwrap_or_else(PoisonError::into_inner).take();
    let Some(member) = step else {
        return;
    };
    let policy = HeaderName::from_static("x-busbar-route-policy");
    let target = HeaderName::from_static("x-busbar-route-target");
    headers.remove(&target);
    headers.insert(policy, HeaderValue::from(route));
    if let Some(value) = member.and_then(|member| HeaderValue::from_str(&member).ok()) {
        headers.insert(target, value);
    }
}

/// Stamp `Retry-After: <seconds>` on `response` when a wait is stated: the one place a plane answer's
/// retry wait becomes a header, for the mounted and the native listener alike.
pub(crate) fn retry_header(response: &mut PlaneResponse, retry_after: Option<u64>) {
    if let Some(seconds) = retry_after {
        if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
    }
}

/// Allocate only the unit identity. The retained task's checked member-set receipt owns the later
/// monetary admission; allocation itself charges nothing and acquires no governor hold.
fn allocate_unit(
    seat: &PortSeat,
    billing: Option<&PortBilling>,
    ctx: &PlaneReqCtx,
) -> Option<Unit> {
    let billing = billing?;
    ctx.gov.as_ref()?.key.as_ref()?;
    app_of(&ctx.engine)?;
    Some(billing.allocate(seat.driver.usage_classes()))
}

/// A unit's settlement, owed once whatever becomes of the request: dropped unfinished (a panic, a cancelled
/// task) it settles as `end_of(502, false)`, so the unit never stays open and its hold never leaks. The money
/// rule is that a session bills exactly the usage it accepted, once, whatever its ending: a dropped or failed
/// session bills what it accepted so far, a request whose far end was dialled stays counted as having run, an
/// unpriced final report writes `BUSBAR-5046` `plane-usage-unread` and leaves the unit unresolved, and a
/// refused report is audited, never billed.
struct Settle {
    billing: PortBilling,
    key: busbar_contract::UnitKey,
    done: bool,
}

impl Settle {
    fn finish(mut self, status: u16, ran: bool) {
        self.done = true;
        self.billing
            .settle(self.key, end_of(u32::from(status), ran));
    }
}

impl Drop for Settle {
    fn drop(&mut self) {
        if !self.done {
            self.billing.settle(self.key, end_of(502, false));
        }
    }
}

/// The client sink that also remembers the status of the head the plane wrote, so the unit settles by what the
/// client was answered (0 = no head was written), and that closes the response body at the plane's `End`: a session
/// that outlives its response (a held channel, a media bridge, a DETACH) must not hold its client's body open. What
/// the plane writes after the end has no client to go to and is dropped (the client is not gone, so `true`).
struct Counted {
    inner: Mutex<Option<Pipe>>,
    status: Arc<AtomicU16>,
}

impl ClientSink for Counted {
    fn poll_items(
        &self,
        cx: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        for item in &*items {
            if let ToClient::Head { status, .. } = item {
                let _ =
                    self.status
                        .compare_exchange(0, *status, Ordering::Relaxed, Ordering::Relaxed);
            }
        }
        let ended = items.iter().any(|item| matches!(item, ToClient::End));
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(pipe) = inner.as_mut() else {
            items.clear();
            return std::task::Poll::Ready(true);
        };
        let taken = std::task::ready!(pipe.poll_items(cx, items));
        if ended {
            *inner = None;
        }
        std::task::Poll::Ready(taken)
    }
}

/// The two ends of a streamed reply: the sink the session writes to (its head status kept in `status`), the head
/// the response begins with, and the body that follows it, joined by the body's one slot.
fn streamed(status: Arc<AtomicU16>) -> (Counted, oneshot::Receiver<(u16, HeadFields)>, PipeBody) {
    let (head_tx, head_rx) = oneshot::channel();
    let (body_tx, body_rx) = mpsc::channel(1);
    let sink = Counted {
        inner: Mutex::new(Some(Pipe {
            head: Some(head_tx),
            body: Some(tokio_util::sync::PollSender::new(body_tx)),
        })),
        status,
    };
    (sink, head_rx, PipeBody(body_rx))
}

async fn answer(
    seat: &PortSeat,
    route: &Mounted,
    billing: Option<&PortBilling>,
    generation: Option<&Arc<super::serve::DataRoutes>>,
    mut ctx: PlaneReqCtx,
) -> PlaneResponse {
    // The request's ONE clock reading: its wall seconds date the unit, its monotonic reading is
    // what the money gate judges at (the gate reads no clock of its own).
    let at = busbar_kernel::store::Stamp::now();
    let now_s = at.wall_ns / 1_000_000_000;
    let bearer = bearer_of(&ctx.headers);
    // The principal, its admitted key and any signed authority are the native chain's, resolved
    // before billing (BA-F-9: the mount runs no chain of its own).
    let resolved = ctx.principal.take().and_then(|p| p.0);
    let seen = if resolved.is_some() || resolves_credential(route.effective) {
        let open = app_of(&ctx.engine).is_some_and(|app| app.auth.is_open());
        seen_of(resolved, bearer.is_some(), open)
    } else {
        Seen::Anonymous
    };
    // The occurrence proof owns its original key. An unrelated resolved key may not
    // select the payer before the atomic one-shot registration below.
    if let Some(authority) = &ctx.signed_authority {
        if !ctx
            .gov
            .as_ref()
            .and_then(|gov| gov.key.as_ref())
            .is_some_and(|key| Arc::ptr_eq(key, authority.original_key()))
        {
            return failed(StatusCode::UNAUTHORIZED);
        }
    }
    let mut unit = allocate_unit(seat, billing, &ctx);
    // The unit counts only what its route charges (DESIGN-REFINE MONEY-DECLARED-UNITS): a class
    // outside the route's record is dropped as undeclared, so a counted unit settles at nothing.
    if let Some(unit) = unit.as_mut() {
        unit.money.bind_charges(route.record.charges.clone());
    }
    // A billable unit opens only while its node's journal can record its money.
    if unit.is_some() {
        let gate = generation.and_then(|routes| routes.post.node());
        let admitted = crate::root::plane_node::Node::money_instant(at.mono_ns);
        if let Some(Err(refusal)) = gate.map(|node| node.money_gate(admitted)) {
            let target = ctx
                .uri
                .path_and_query()
                .map_or(ctx.path.as_str(), |pq| pq.as_str());
            return render_kernel_refusal(seat, route.route, ctx.method.as_str(), target, refusal);
        }
    }

    // The id the unit's sealed record carries: the answer is stamped with it.
    let unit_id = unit.as_ref().and_then(|unit| {
        generation
            .and_then(|routes| routes.post.node())
            .and_then(|node| node.unit_id(unit.ctx.key))
    });
    let settle = match (&unit, billing) {
        (Some(unit), Some(billing)) => Some(Settle {
            billing: billing.clone(),
            key: unit.ctx.key,
            done: false,
        }),
        _ => None,
    };
    let invocation = match (&mut unit, generation) {
        (Some(unit), Some(generation)) => match generation.native_unit(seat, unit, &ctx) {
            Ok(invocation) => Some(invocation),
            Err(why) => {
                tracing::warn!(instance = %seat.instance, why, "native invocation refused");
                return failed(StatusCode::SERVICE_UNAVAILABLE);
            }
        },
        (Some(_), None) => return failed(StatusCode::SERVICE_UNAVAILABLE),
        (None, _) => None,
    };
    let retry_after = Arc::new(Mutex::new(None));
    let admission = match (unit, &invocation, billing) {
        (Some(unit), Some(invocation), Some(billing)) => {
            let Some(app) = app_of(&ctx.engine) else {
                return failed(StatusCode::SERVICE_UNAVAILABLE);
            };
            let mut allocation = match RequestAllocation::new(
                invocation.context.clone(),
                Arc::clone(&app.cost),
                now_s,
            )
            // The route's fee units, read once from its record: its admission fee is theirs.
            .map(|allocation| allocation.charging(route.record.fee_units()))
            {
                // A route that charges no money unit admits a counted unit: no price, no budget.
                Ok(allocation) if !route.record.charges_money() => {
                    allocation.with_downgrades(billing.governance()).counted()
                }
                Ok(allocation) => allocation.with_downgrades(billing.governance()),
                Err(_) => return failed(StatusCode::SERVICE_UNAVAILABLE),
            };
            // BUDGET-FLEET-CAP: on a shared store, top up this node's fleet credit before
            // admission.
            allocation.prepare_fleet_caps().await;
            let Some(original_route) = seat.retain_route(&invocation.context, route.route) else {
                return failed(StatusCode::SERVICE_UNAVAILABLE);
            };
            let billing = billing.clone();
            let classes = seat.driver.usage_classes();
            let fee_units = seat.driver.fee_units_charged(&route.record.charges);
            let route_id = route.route;
            let retry_after = Arc::clone(&retry_after);
            Some(Arc::new(
                Pending::new(
                    allocation,
                    Arc::clone(&seat.request_routes),
                    unit.journal.clone(),
                    move |receipt| {
                        use busbar_kernel::refusal::RefusalMap;
                        let unavailable = || {
                            busbar_kernel::refusal::CoreRefusals::new()
                                .for_core(route_id, busbar_plugin_sdk::fail::refused::R_NO_ROUTE)
                        };
                        let receipt = receipt.begin().map_err(|_| unavailable())?;
                        let request = billing
                            .admit_existing(
                                receipt,
                                classes,
                                busbar_kernel::plane_driver::FeeRefund::PlaneFeeUnits(fee_units),
                            )
                            .map_err(|error| match error {
                                NativeAdmissionError::Blocked(blocked) => {
                                    let (refusal, wait) = blocked_client(&blocked);
                                    *retry_after.lock().unwrap_or_else(PoisonError::into_inner) =
                                        wait;
                                    refusal
                                }
                                _ => unavailable(),
                            })?;
                        let rollback = billing
                            .admission_rollback(&request)
                            .map_err(|_| unavailable())?;
                        AdmittedUnit::ordinary(request, unit, rollback).map_err(|_| unavailable())
                    },
                )
                .with_channel_budget(seat.channel_budget.unit())
                .with_route(original_route),
            ))
        }
        (None, None, _) => None,
        _ => return failed(StatusCode::SERVICE_UNAVAILABLE),
    };
    let http = http_in(&mut ctx);
    let request = ctx.request.clone();
    // NEEDS 326 (D6, security): the port mount verifies no signature of its own. A signed route is verified only by
    // its bound auth instance on the native path, before the plane sees a byte; here a SIGNED_INGRESS route
    // states no verified sighting, so it admits nothing.
    let signed = None;
    let members = if route.catalog {
        members_of(&ctx.engine, ctx.gov.as_ref())
    } else {
        Vec::new()
    };
    let status = Arc::new(AtomicU16::new(0));
    let (pipe, mut head_rx, body_rx) = streamed(Arc::clone(&status));
    let route_step = route_seen();
    let client = seeing(Arc::new(pipe), route_step.as_ref());
    let served_route = route.route;
    let (seat, route) = (seat.clone(), route.clone());
    // The session outlives this call when its reply is still being written, so it owns everything it borrows.
    let mut session = tokio::spawn(async move {
        let creds = Credentials {
            bearer: bearer.as_deref().map(Presented::new),
            principal: match seen {
                Seen::Verified(p) => Principal::Verified(Subject::Principal(Arc::new(p))),
                Seen::Rejected => Principal::Rejected(R_BAD_CREDENTIAL),
                Seen::Anonymous => Principal::Anonymous,
            },
            operator: false,
            signed,
        };
        let input = ServeIn {
            request,
            admission,
            invocation: invocation.as_ref().map(|owner| owner.context.clone()),
            route: route.route,
            http,
            creds,
            audience: seat.audience.as_deref().unwrap_or_default(),
            now_s,
            unit: None,
            upstream: seat.upstream.clone(),
            client: Some(client),
            carrier: seat.carrier.clone(),
            intents: Arc::clone(&seat.intents),
            members,
            // A mounted route's request states no deadline of its own here.
            deadline: None,
        };
        let served = seat.driver.serve(input).await;
        drop(invocation);
        if let Err(error) = &served {
            tracing::warn!(instance = %seat.instance, route = route.route, ?error, "a plane request failed");
        }
        if let Some(settle) = settle {
            match &served {
                Ok(Served::Refused(items)) => {
                    settle.finish(port_admin::joined(items.items.clone()).0, false)
                }
                Ok(Served::Ran(_)) => settle.finish(
                    match status.load(Ordering::Relaxed) {
                        0 => 502,
                        status => status,
                    },
                    true,
                ),
                Err(_) => settle.finish(502, false),
            }
        }
        served
    });
    let mut response = tokio::select! {
        head = &mut head_rx => match head {
            Ok((status, fields)) => with_head(status, fields, Body::new(body_rx)),
            // The session ended without writing a head.
            Err(_) => finished(session.await),
        },
        done = &mut session => match head_rx.try_recv() {
            // It wrote its head and ended before this call looked: what is left of its body is in the slot.
            Ok((status, fields)) => with_head(status, fields, Body::new(body_rx)),
            Err(_) => finished(done),
        },
    };
    let wait = *retry_after.lock().unwrap_or_else(PoisonError::into_inner);
    retry_header(&mut response, wait);
    stamp_request_id(response.headers_mut(), unit_id);
    stamp_route(response.headers_mut(), served_route, route_step.as_deref());
    response
}

/// §12.27 step 1's header test: the request asks to switch protocols to a word `carrier` takes
/// (`connection` lists the `upgrade` token and `upgrade` lists a word the listener's upgrade transport
/// declares, D_UPGRADE_WORD; both case-insensitive). Core names no protocol: the words are the
/// transport's. A listener with no upgrade transport takes no word, so any switch it is asked for is
/// one it cannot carry (step 2's 501), never a request that does not ask (400).
pub(crate) fn asks_upgrade<'a>(
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
    carrier: Option<&super::min3_boot::transports::ServedTransport>,
) -> bool {
    fn lists(value: &[u8], wanted: impl Fn(&str) -> bool) -> bool {
        std::str::from_utf8(value)
            .is_ok_and(|value| value.split(',').any(|item| wanted(item.trim())))
    }
    let (mut connection, mut upgrade) = (false, false);
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            connection |= lists(value, |item| item.eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("upgrade") {
            upgrade |= lists(value, |item| {
                !item.is_empty() && carrier.is_none_or(|carrier| carrier.takes_upgrade(item))
            });
        }
    }
    connection && upgrade
}

/// What core does with an authorized ROUTE_UPGRADE request (§12.27 steps 1-2). The header and
/// instance tests run after the route's auth, not before as step 1 lists them: on the native
/// listener an anonymous request to a missing route and to a gated one look the same, and a pre-auth
/// 400 or 501 would tell an anonymous caller that the route exists, that it upgrades and what the
/// listener lacks. A refusal is written before any 101 as a plain status
/// response the plane renders (`render(RENDER_REFUSAL)`), and the plane's `request` is never called.
pub(crate) enum UpgradeStep<'a> {
    /// The request does not ask to switch to a word the listener takes (400 R_INVALID), or no admitted
    /// instance on this listener declares an upgrade word, D_UPGRADE_WORD (501 R_UNSUPPORTED).
    Refuse(busbar_kernel::refusal::ClientRefusal),
    /// Hand the request to this instance (§12.27 steps 2-5). THE HAND-OVER SEAM for the step that
    /// links the upgrade transport (E9b): the request is consumed once with the kernel's
    /// `CompletingPhysicalRequest::complete_upgrade(authorization)`, whose `PhysicalUpgrade` carries
    /// the charged head, the verified identity, the governed key and the plane route. The carrier
    /// then calls the plane's `request` on that head with an empty body, commits on its
    /// RESPOND(101) and `begin`s this instance with CONN_UPGRADED and the head + H_STATUS(101) + the
    /// plane's PAIR*. Until that adopter is linked, listener-plan assembly refuses a candidate
    /// whose upgrade routes could reach this arm.
    HandOver(&'a super::min3_boot::transports::ServedTransport),
}

/// The words of core's two refusals before any 101: the native admission table's own texts (KA-F47: core
/// names no transport), so the port mount and the native listener answer the same.
pub(crate) use busbar_kernel::auth::admission_table::{
    TEXT_NOT_AN_UPGRADE as NOT_AN_UPGRADE, TEXT_NO_UPGRADE_TRANSPORT as NO_UPGRADE_TRANSPORT,
};

pub(crate) fn upgrade_step(
    asks: bool,
    carrier: Option<&super::min3_boot::transports::ServedTransport>,
) -> UpgradeStep<'_> {
    use busbar_kernel::refusal::ClientRefusal;
    use busbar_plugin_sdk::fail::refused::{R_INVALID, R_UNSUPPORTED};
    match (asks, carrier) {
        (false, _) => UpgradeStep::Refuse(ClientRefusal {
            status: 400,
            code: R_INVALID,
            text: NOT_AN_UPGRADE.into(),
        }),
        (true, None) => UpgradeStep::Refuse(ClientRefusal {
            status: 501,
            code: R_UNSUPPORTED,
            text: NO_UPGRADE_TRANSPORT.into(),
        }),
        (true, Some(carrier)) => UpgradeStep::HandOver(carrier),
    }
}

/// The client items of core's refusal on an upgrade route: the plane's rendering of it on that
/// route (the plane is lent the head, never called with `request`), else core's plain refusal.
pub(crate) fn upgrade_refusal_items(
    seat: &PortSeat,
    route: u32,
    head: &Arc<busbar_kernel::inbound::request_snapshot::ChargedRequestSnapshot>,
    withheld: &Arc<[Box<str>]>,
    request_id: u64,
    refusal: busbar_kernel::refusal::ClientRefusal,
) -> Vec<ToClient> {
    let mut http = HttpIn::new(
        HttpHead::Snapshot(Arc::clone(head)),
        Bytes::new(),
        request_id,
    );
    // The plane renders the refusal on the head it is lent: never the route's credential carriers.
    http.withhold(Arc::clone(withheld));
    // A direct call on this thread; the snapshot `head` keeps the request's charged input for it.
    match seat.driver.render_refusal_now(route, &http, &refusal) {
        Ok(items) => items,
        Err(_) => port_auth::plain_refusal(&refusal),
    }
}

/// One spec per (data route, verb) of every seat, catalog routes included. A signed route is verified by its bound
/// auth instance on the native path; this mount admits none (NEEDS 326).
pub(crate) fn routes(
    seats: &[PortSeat],
    billing: Option<&PortBilling>,
    generation: Option<Arc<super::serve::DataRoutes>>,
) -> Vec<PlaneRouteSpec> {
    let mut out = Vec::new();
    for seat in seats {
        for route in seat.driver.routes().data.iter() {
            // A listing served on another plane's line of the same path is mounted there alone.
            if generation
                .as_ref()
                .is_some_and(|routes| routes.listings.rides(&seat.instance, route.route))
            {
                continue;
            }
            for method in methods_of(route.methods) {
                let seat = seat.clone();
                let mounted = route.clone();
                let billing = billing.cloned();
                let generation = generation.clone();
                out.push(PlaneRouteSpec {
                    path: route.pattern.to_string(),
                    method,
                    auth: auth_of(route.effective),
                    handler: Arc::new(move |ctx: PlaneReqCtx| -> PlaneRouteFuture {
                        let seat = seat.clone();
                        let mounted = mounted.clone();
                        let billing = billing.clone();
                        let generation = generation.clone();
                        Box::pin(async move {
                            answer(&seat, &mounted, billing.as_ref(), generation.as_ref(), ctx)
                                .await
                        })
                    }),
                });
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "tests/one_authn_path.rs"]
mod one_authn_path;

#[cfg(test)]
#[path = "tests/port_mount.rs"]
mod tests;
