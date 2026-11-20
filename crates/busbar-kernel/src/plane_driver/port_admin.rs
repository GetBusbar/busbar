// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ROUTE_ADMIN on the admin listener (IF §8.6, PLANE-DRIVER slice 8): the admin routes the MIN-3 plane instances
//! declare, served through [`PortDriver::serve`] for an operator.
//!
//! The admin router borrows the request generation's completed seats. The operator chain has
//! already authenticated this request before it reaches these routes; the generation and its
//! instances stay owned for the entire asynchronous answer.

use busbar_contract::route::{method_bit, path_matches, PATH_PATTERN};

use super::port::PortSeat;
use super::port_routes::Mounted;
use super::port_session::ToClient;
use super::HeadFields;

/// The admin route of `routes` the request names: its method is in the route's mask and its path matches the
/// route's pattern. First match in route order.
#[must_use]
pub fn matching<'a>(routes: &'a [Mounted], method: &str, path: &str) -> Option<&'a Mounted> {
    let bit = method_bit(method);
    if bit == 0 {
        return None;
    }
    routes
        .iter()
        .find(|m| m.methods & bit != 0 && path_matches(PATH_PATTERN, &m.pattern, path))
}

/// The mutation budget class the seated plane whose admin route `method` `path` names DECLARES for it
/// ([`super::port_routes::AdminRate`], read from its fragment when the route was mounted), or `None`
/// when no seated plane's route answers it or that route declares none for `method`. The seat is
/// the one [`answer`] serves: the first in seat order. `path` is relative to the admin mount.
#[must_use]
pub fn declared_class(
    seats: &[PortSeat],
    method: &str,
    path: &str,
) -> Option<crate::ratelimit::MutationClass> {
    let bit = method_bit(method);
    let (routes, route) = seats.iter().find_map(|seat| {
        let routes = seat.driver.routes();
        matching(&routes.admin, method, path).map(|m| (routes, m.route))
    })?;
    routes
        .admin_rates
        .iter()
        .find(|rate| rate.route == route && rate.methods & bit != 0)
        .map(|rate| rate.class)
}

pub use crate::off_path::plane_port_admin::admin_conflict;

/// Whether an installed plane declares an admin route this request names (so the caller reads the body and asks
/// [`answer`]; any other request is the router's).
#[must_use]
pub fn serves(seats: &[PortSeat], method: &str, path: &str) -> bool {
    seats
        .iter()
        .any(|seat| matching(&seat.driver.routes().admin, method, path).is_some())
}

/// The status, head fields and joined body of the client items. No head = the plane wrote no answer: 502 with
/// nothing, never a 200 nobody stated. Trailers and the end mark carry nothing on a buffered reply.
#[must_use]
pub fn joined(items: Vec<ToClient>) -> (u16, HeadFields, Vec<u8>) {
    let mut head = None;
    let mut body = Vec::new();
    for item in items {
        match item {
            ToClient::Head { status, fields } => {
                head.get_or_insert((status, fields));
            }
            ToClient::Body(bytes) | ToClient::Msg { bytes, .. } => body.extend_from_slice(&bytes),
            ToClient::Trailers(_) | ToClient::End => {}
        }
    }
    match head {
        Some((status, fields)) => (status, fields, body),
        None => (502, Vec::new(), Vec::new()),
    }
}

/// One admin request the admin listener's operator chain admitted.
pub struct AdminRequest {
    pub request: crate::limits::process_admission::RequestLease,
    pub method: String,
    pub path: String,
    pub query: String,
    /// The request's head fields as they arrived, credential carriers included: [`answer`] strips
    /// them before anything is handed to the plane.
    pub headers: axum::http::HeaderMap,
    /// The carriers the admin gate consumed judging this request (its `ConsumedCredentials`
    /// extension): every one is stripped from the head the plane is handed, as the data router
    /// strips them, and the gate's hold on the caller credential is released before the plane
    /// is entered. `None`: the gate judged nothing (the floor still applies).
    pub consumed: Option<crate::auth::ConsumedCredentials>,
    /// Who the admin gate admitted (its `AuthPrincipal` extension): the subject the plane's
    /// admin route is served as, and so the principal every audit row it states is written under.
    pub principal: crate::auth::AuthPrincipal,
    pub body: bytes::Bytes,
    pub request_id: u64,
    pub now_s: u64,
}

/// The head fields a plane's admin route is handed: everything the request carried except a
/// client credential, in the order it arrived. The floor is the data path's one strip set
/// ([`super::port::is_client_credential`]: core's own fields and every carrier an admitted auth
/// instance declares); [`answer`] also strips every carrier the admin gate consumed
/// ([`AdminRequest::consumed`]) before the head is copied for the plane. The gate has judged the
/// credential already and the plane is told only that the caller is the operator
/// (`Credentials::operator`) and who the gate admitted ([`AdminRequest::principal`]); the secret
/// itself never crosses to the plane.
pub(crate) fn plane_headers(
    headers: impl IntoIterator<Item = (String, Vec<u8>)>,
) -> Vec<(String, Vec<u8>)> {
    headers
        .into_iter()
        .filter(|(name, _)| !super::port::is_client_credential(name))
        .collect()
}

/// A plane's answer: status, head fields, body.
pub type AdminAnswer = (u16, HeadFields, Vec<u8>);

pub use crate::off_path::plane_port_admin::answer;

#[cfg(test)]
#[path = "tests/port_admin_tests.rs"]
mod tests;
