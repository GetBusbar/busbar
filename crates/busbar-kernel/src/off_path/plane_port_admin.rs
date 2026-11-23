// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::port_admin`'s off-path code: the admin-route conflict check a candidate
//! generation's seats pass before they are published (`export::plugin::assemble_routes`), once
//! per generation, and the answer to an operator's admin request on the admin listener, an
//! operator action behind the admin gate. Neither runs per data-plane request.

use busbar_contract::route::{method_bit, PATH_PATTERN};

use crate::plane_driver::port::{HttpHead, HttpIn, PortSeat, ServeIn, Served};
use crate::plane_driver::port_admin::{joined, matching, AdminAnswer, AdminRequest};
use crate::plane_driver::port_auth::{Credentials, Principal, Subject};
use crate::plane_driver::port_egress::{OperatorEgress, OperatorUpstream};

/// Two seated planes whose admin routes one operator request could name at an equal precedence
/// (CG-62, the data listener's rule): [`answer`] serves the first plane in seat order, so the
/// other's route would be shadowed without a word. The candidate holding both is refused before
/// its seats are published, naming the listener, both planes, the methods and the paths, and how
/// to resolve it. A plane's own routes are its own to order.
///
/// [`answer`]: crate::plane_driver::port_admin::answer
///
/// # Errors
/// The conflict, as the operator reads it.
pub fn admin_conflict(seats: &[PortSeat]) -> Result<(), String> {
    use crate::guest::{Claimant, GuestList, GuestRefusal, Line, LineAuth, Route};
    use busbar_contract::route::{AuthPoints, PATH_EXACT};
    let lines = seats
        .iter()
        .flat_map(|seat| {
            seat.driver.routes().admin.iter().map(move |route| Line {
                route: Route {
                    methods: route.methods,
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
                protocol: 0,
                auth: LineAuth::None,
                upgrade: None,
                offered: AuthPoints::EMPTY,
            })
        })
        .collect();
    let Err(GuestRefusal::EqualPrecedence(pair)) = GuestList::seal(lines) else {
        return Ok(());
    };
    let named = |line: &Line| {
        let verbs = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
            .into_iter()
            .filter(|verb| line.route.methods & method_bit(verb) != 0)
            .collect::<Vec<_>>()
            .join("|");
        let instance = match &line.claimant {
            Claimant::Plane(instance) => instance.as_str(),
            Claimant::Need(instance, _) | Claimant::Clean(instance) => instance.as_str(),
        };
        format!("plane `{instance}` {verbs} {}", line.route.path)
    };
    Err(format!(
        "the admin listener: admin route conflict between {} and {}; one operator request would \
         reach only the first. Disable one of the two plane instances",
        named(&pair.0),
        named(&pair.1)
    ))
}

/// The answer of the installed plane whose admin route the request names, or `None` when no installed plane has
/// one (the router answers not-found). A plane that fails the request answers 502 with nothing.
/// Off the request path: an operator's admin action, served on the admin listener behind its gate.
pub async fn answer(seats: &[PortSeat], request: AdminRequest) -> Option<AdminAnswer> {
    let (seat, route) = seats.iter().find_map(|seat| {
        matching(&seat.driver.routes().admin, &request.method, &request.path)
            .map(|route| (seat, route.route))
    })?;
    let AdminRequest {
        request,
        method,
        path,
        query,
        mut headers,
        consumed,
        principal,
        body,
        request_id,
        now_s,
    } = request;
    // Every carrier the gate consumed is withheld, then the gate's hold on the caller credential
    // is released: neither crosses to the plane.
    if let Some(consumed) = consumed {
        consumed.strip(&mut headers);
    }
    let headers = headers
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    // A FORWARD the admin route states is the operator's own egress (`OperatorUpstream`): walked
    // only to the one member the plane names, under no unit, billed to no one, recorded under the
    // instance and the admitted operator.
    let upstream = seat.upstream.clone().map(|inner| {
        std::sync::Arc::new(OperatorUpstream::new(
            inner,
            OperatorEgress {
                instance: seat.instance.clone(),
                principal: principal
                    .0
                    .as_ref()
                    .map_or_else(String::new, |admitted| admitted.id.clone()),
            },
        )) as std::sync::Arc<dyn crate::plane_driver::port_egress::PortUpstream>
    });
    // The plane's admin route is served as the principal the admin gate admitted: the subject its
    // identity records and every audit row it states name.
    let principal = match principal.0 {
        Some(admitted) => Principal::Verified(Subject::Principal(std::sync::Arc::new(admitted))),
        None => Principal::Anonymous,
    };
    let input = ServeIn {
        request,
        admission: None,
        invocation: None,
        route,
        http: HttpIn::new(
            HttpHead::Text {
                method,
                path,
                query,
                headers: plane_headers(headers),
            },
            body,
            request_id,
        ),
        creds: Credentials {
            bearer: None,
            principal,
            operator: true,
            signed: None,
        },
        audience: "",
        now_s,
        unit: None,
        upstream,
        client: None,
        carrier: None,
        intents: std::sync::Arc::clone(&seat.intents),
        members: Vec::new(),
        deadline: None,
    };
    Some(match Box::pin(seat.driver.serve(input)).await {
        Ok(Served::Refused(refused)) => joined(refused.items),
        Ok(Served::Ran(ran)) => joined(ran.client),
        Err(error) => {
            tracing::warn!(instance = %seat.instance, route, ?error, "a plane admin request failed");
            (502, Vec::new(), Vec::new())
        }
    })
}

/// The head fields a plane's admin route is handed: everything the request carried except a
/// client credential, in the order it arrived. The floor is the data path's one strip set
/// ([`crate::plane_driver::port::is_client_credential`]: core's own fields and every carrier an
/// admitted auth instance declares); [`answer`] also strips every carrier the admin gate consumed
/// ([`AdminRequest::consumed`]) before the head is copied for the plane. The gate has judged the
/// credential already and the plane is told only that the caller is the operator
/// (`Credentials::operator`) and who the gate admitted ([`AdminRequest::principal`]); the secret
/// itself never crosses to the plane. Off the data path: its one caller is [`answer`], once per
/// operator request on the admin listener.
pub(crate) fn plane_headers(mut headers: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    headers.retain(|(name, _)| !crate::plane_driver::port::is_client_credential(name));
    headers
}
