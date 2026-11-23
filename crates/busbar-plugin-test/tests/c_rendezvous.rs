// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-RENDEZVOUS (DESIGN-REFINE §18, NEEDS 283): the reference plane image (`fixtures/ref_plane.rs`), admitted
//! through the loader exactly as a dropped-in plane is, driven through the plane port as core's session task
//! drives it: the client's offer becomes a `RENDEZVOUS(RV_ACCEPT)`, core's local description becomes the client's
//! `201` answer, each message the accepted datagram session carries comes back on its own stream, and the session
//! finishes when the datagram session closes. A refused rendezvous reaches the client with core's status.
//!
//! This test plays core's side of the port (the description core's datagram rendezvous returns and the message
//! pieces its bridge delivers). Core's own end of that path, a datagram carrier over the admitted datagram
//! transport installed as the plane seats' RENDEZVOUS service, is not built at boot yet (`min3_boot`
//! `plane_services`: media none); that is a NEEDS row of card R35, and a message transport plugin's conformance drives the
//! whole path through the built binary with this image once it is.
#![forbid(unsafe_code)]

#[path = "fixtures/ref_plane.rs"]
mod ref_plane;

use busbar_contract::abi::transport::route::METHOD_POST;
use busbar_plugin_abi::fail::failed::F_UNAVAILABLE;
use busbar_plugin_abi::plane as p;
use busbar_plugin_abi::records::Reply;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::codec::plane::encode_refusal;
use busbar_ports::plane::{PlaneIn, PlaneOut, PlanePort, PlaneSession};
use busbar_ports::PortError;

/// A client's offer and core's local description (opaque text to the plane; SDP in a real session).
const OFFER: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=offer\r\n";
const ANSWER: &str = "v=0\r\no=- 2 1 IN IP4 192.0.2.2\r\ns=answer\r\n";

/// What one answer told core, owned.
#[derive(Debug, PartialEq, Eq)]
enum Told {
    Respond(u16),
    Header(String, Vec<u8>),
    Body(Vec<u8>),
    End,
    Rendezvous {
        exchange: u32,
        flags: u32,
        description: String,
    },
    ExMsg {
        exchange: u32,
        flags: u32,
        stream: u64,
        bytes: Vec<u8>,
    },
    Finish,
    Other,
}

fn told(out: PlaneOut<'_>) -> Told {
    match out {
        PlaneOut::Respond { status } => Told::Respond(status),
        PlaneOut::Header(name, value) => Told::Header(name.to_owned(), value.to_vec()),
        PlaneOut::Body(bytes) => Told::Body(bytes.to_vec()),
        PlaneOut::End => Told::End,
        PlaneOut::Rendezvous {
            exchange,
            flags,
            description,
        } => Told::Rendezvous {
            exchange,
            flags,
            description: description.to_owned(),
        },
        PlaneOut::ExMsg {
            exchange,
            flags,
            stream,
            bytes,
        } => Told::ExMsg {
            exchange,
            flags,
            stream,
            bytes: bytes.to_vec(),
        },
        PlaneOut::Finish => Told::Finish,
        _ => Told::Other,
    }
}

fn opened() -> (Harness, std::sync::Arc<dyn PlanePort>) {
    let h = Harness::admit(ref_plane::PLUGIN.plugin(), FakeNeeds::new())
        .unwrap_or_else(|refusal| panic!("the reference plane is admitted: {refusal:?}"));
    let port = h
        .open_plane(ref_plane::ROOT_TERM, b"{}")
        .unwrap_or_else(|error| panic!("the reference plane opens: {error:?}"));
    (h, port)
}

fn request(port: &dyn PlanePort, offer: &str) -> (Result<PlaneSession, PortError>, Vec<Told>) {
    let req = PlaneIn {
        route: ref_plane::ROUTE,
        flags: 0,
        auth: p::AUTH_PRINCIPAL,
        method: "POST",
        path: ref_plane::PATH,
        query: "",
        headers: &[],
        identity: &[],
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    };
    let mut seen = Vec::new();
    let session = port.request(&req, offer.as_bytes(), &mut |out| seen.push(told(out)));
    (session, seen)
}

fn piece(
    port: &dyn PlanePort,
    session: &mut PlaneSession,
    from: u32,
    flags: u32,
    bytes: &[u8],
) -> Vec<Told> {
    let mut seen = Vec::new();
    port.piece(
        session,
        from,
        ref_plane::EXCHANGE,
        flags,
        bytes,
        &mut |out| seen.push(told(out)),
    )
    .unwrap_or_else(|error| panic!("piece({from}, {flags:#x}) is answered: {error:?}"));
    seen
}

/// A message piece on the rendezvous exchange: the stream id (one U64Rec, little-endian), then the payload.
fn message(stream: u64, payload: &[u8]) -> Vec<u8> {
    let mut bytes = stream.to_le_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn c_rendezvous_the_reference_plane_declares_one_holder_route_that_opens_a_unit() {
    let (_h, port) = opened();
    let routes = port.routes();
    assert_eq!(routes.len(), 1, "one route");
    assert_eq!(
        (routes[0].route, routes[0].methods, &*routes[0].pattern),
        (ref_plane::ROUTE, METHOD_POST, ref_plane::PATH)
    );
    assert_eq!(
        port.route_admission(ref_plane::ROUTE),
        Some((p::SCOPE_NONE, p::MONEY_UNIT, p::CALLERS_SHARED, ""))
    );
    assert_eq!(port.route_caller(ref_plane::ROUTE), Some(p::CALLER_HOLDER));
}

#[test]
fn c_rendezvous_an_accepted_rendezvous_answers_the_client_and_echoes_each_message() {
    let (_h, port) = opened();
    let (session, seen) = request(&*port, OFFER);
    let mut session =
        session.unwrap_or_else(|error| panic!("the offer opens a session: {error:?}"));
    // The offer goes to core as the accept of client exchange EXCHANGE; the client hears nothing yet.
    assert_eq!(
        seen,
        [Told::Rendezvous {
            exchange: ref_plane::EXCHANGE,
            flags: p::RV_ACCEPT,
            description: OFFER.to_owned(),
        }]
    );

    // Core's local description is the client's answer.
    assert_eq!(
        piece(
            &*port,
            &mut session,
            p::FROM_CORE,
            p::P_RENDEZVOUS,
            ANSWER.as_bytes()
        ),
        [
            Told::Respond(201),
            Told::Header("content-type".to_owned(), b"application/sdp".to_vec()),
            Told::Body(ANSWER.as_bytes().to_vec()),
            Told::End,
        ]
    );

    // Each message comes back unchanged, on the exchange and the stream it arrived on, TEXT as TEXT, BINARY as
    // BINARY, FIN kept.
    assert_eq!(
        piece(
            &*port,
            &mut session,
            p::FROM_CLIENT,
            p::P_TEXT | p::P_FIN,
            &message(5, b"hello")
        ),
        [Told::ExMsg {
            exchange: ref_plane::EXCHANGE,
            flags: p::MSG_TEXT | p::MSG_FIN,
            stream: 5,
            bytes: b"hello".to_vec(),
        }]
    );
    assert_eq!(
        piece(
            &*port,
            &mut session,
            p::FROM_CLIENT,
            p::P_BINARY,
            &message(7, &[0, 1, 2, 0xff])
        ),
        [Told::ExMsg {
            exchange: ref_plane::EXCHANGE,
            flags: p::MSG_BINARY,
            stream: 7,
            bytes: vec![0, 1, 2, 0xff],
        }]
    );

    // The datagram session closed: the plane finishes.
    assert_eq!(
        piece(&*port, &mut session, p::FROM_CLIENT, p::P_END, &[]),
        [Told::Finish]
    );
    port.end(session, &mut |_| {})
        .unwrap_or_else(|error| panic!("end is answered: {error:?}"));
}

#[test]
fn c_rendezvous_a_refused_rendezvous_reaches_the_client_with_cores_status() {
    let (_h, port) = opened();
    let (session, _) = request(&*port, OFFER);
    let mut session =
        session.unwrap_or_else(|error| panic!("the offer opens a session: {error:?}"));
    // Core's REFUSAL for a datagram session it could not open (port_intents `rv_failed`, Unavailable).
    let mut refusal = Reply::new();
    encode_refusal(
        &mut refusal,
        502,
        F_UNAVAILABLE,
        "the media session is unavailable",
    )
    .expect("a REFUSAL fits a reply");
    assert_eq!(
        piece(
            &*port,
            &mut session,
            p::FROM_CORE,
            p::P_RV_FAILED,
            refusal.as_bytes()
        ),
        [Told::Respond(502), Told::End, Told::Finish]
    );
    port.end(session, &mut |_| {})
        .unwrap_or_else(|error| panic!("end is answered: {error:?}"));
}

#[test]
fn c_rendezvous_an_early_message_and_an_empty_offer_are_not_echoed() {
    let (_h, port) = opened();
    // An empty body is no session description: refused, and no session exists.
    let (refused, seen) = request(&*port, "");
    assert!(
        matches!(refused, Err(PortError::Refused { .. })),
        "an empty offer is refused"
    );
    assert!(seen.is_empty(), "nothing reaches core for a refused offer");

    let (session, _) = request(&*port, OFFER);
    let mut session =
        session.unwrap_or_else(|error| panic!("the offer opens a session: {error:?}"));
    assert!(
        piece(
            &*port,
            &mut session,
            p::FROM_CLIENT,
            p::P_TEXT,
            &message(1, b"early")
        )
        .is_empty(),
        "no message is echoed before core answered the rendezvous"
    );
    port.end(session, &mut |_| {})
        .unwrap_or_else(|error| panic!("end is answered: {error:?}"));
}
