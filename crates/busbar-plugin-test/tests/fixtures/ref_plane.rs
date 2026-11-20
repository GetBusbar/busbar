// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REFERENCE PLANE (DESIGN-REFINE §18): the plane image of the SDK test kit, beside the reference auth, hook,
//! export and secret. It exists so a transport's conformance can drive a datagram accept through core with no
//! product plane, no product route and no providers catalog: a fixture plane takes the same path as any dropped-in
//! plane and is absent from every release build (never a row of `dist/default/Cargo.toml`; built and signed with
//! the test key by `scripts/test-libs.sh`). Core gains no test door for it.
//!
//! - Root term `echo`: the operator's block for it is `echo:`.
//! - One route, [`ROUTE`] `POST` [`PATH`]: caller class HOLDER (a verified credential holder), money UNIT (the
//!   request opens one unit), scope NONE, callers SHARED (the plane keeps no per-caller state).
//! - `request`: the body is the client's offer (a session description, UTF-8, non-empty). The plane asks core
//!   `RENDEZVOUS(RV_ACCEPT)` with it as client exchange [`EXCHANGE`] and answers nothing to the client yet.
//! - `piece(FROM_CORE, EXCHANGE, P_RENDEZVOUS)`: core's local description. The plane answers the client
//!   `201 Created`, `content-type: application/sdp`, the description as the body (the WHIP answer, RFC 9725 §4.2).
//!   `P_RV_FAILED`: the client gets the status of core's REFUSAL and the session finishes.
//! - `piece(FROM_CLIENT, EXCHANGE, P_TEXT | P_BINARY [| P_FIN])`: bytes = the stream id (8 bytes, little-endian),
//!   then the payload. The plane writes it back unchanged as `EX_MSG` on the same exchange and stream, TEXT as
//!   TEXT, BINARY as BINARY, FIN kept. `P_END` or `P_ERROR` on that exchange (the datagram session closed): FINISH.
//!
//! It never forwards: `upstream` is unsupported, and it names no other kind's concept.

#![forbid(unsafe_code)]

use busbar_contract::abi::transport::route::METHOD_POST;
use busbar_plugin_abi::fail::refused::R_INVALID;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plane::{self as p, tag as t, PlaneReq, Target};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag as record, Out, Records, Reply, Writer};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::vocab::route1::{self, Has};
use busbar_plugin_abi::Plane;

/// The configured root term this plane owns.
pub const ROOT_TERM: &str = "echo";
/// The one route's id and path.
pub const ROUTE: u32 = 1;
pub const PATH: &str = "/rendezvous";
/// The client exchange the accepted datagram session is held under (plane-chosen, ≥ 1).
pub const EXCHANGE: u32 = 1;
/// The answer's media type: a session description (RFC 8866 §5; the WHIP answer, RFC 9725 §4.2).
pub const ANSWER_TYPE: &[u8] = b"application/sdp";
/// The answer's status: the session was created (RFC 9725 §4.2, RFC 9110 §15.3.2).
pub const CREATED: u32 = 201;
/// The bytes of the stream id that starts a message piece on a rendezvous exchange (one U64Rec).
const STREAM_ID: usize = 8;

/// The reference plane.
pub struct RefPlane;

/// One request: whether core has answered the rendezvous (messages are echoed only after it has).
pub struct Echo {
    answered: bool,
}

impl Open for RefPlane {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(RefPlane)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#)
            .item_text(t::D_ROOT_TERM, ROOT_TERM);
        // The route in the one legal shape (D_ROUTE, D_ROUTE_ADMISSION, D_ROUTE_CALLER), judged by the load rules
        // before it is written; each record then becomes one describe item.
        let mut route = Reply::new();
        let written = route1::write_route(
            &mut route,
            &p::RouteRec {
                route: ROUTE,
                methods: METHOD_POST,
                flags: 0,
                auth: 0,
            },
            PATH,
            &p::RouteAdmissionRec {
                route: ROUTE,
                scope: p::SCOPE_NONE,
                money: p::MONEY_UNIT,
                callers: p::CALLERS_SHARED,
            },
            "",
            p::CALLER_HOLDER,
            Has::default(),
        );
        // A route the rules refuse is left out, and the loader then refuses the image for having none.
        if written.is_ok() {
            for rec in Records::new(route.as_bytes()).flatten() {
                d.item(rec.tag, rec.body);
            }
        }
    }
}

/// The client's answer: RESPOND `status`, the PAIRs, the body, END.
fn respond(
    out: &mut Out<'_>,
    status: u32,
    pairs: &[(&str, &[u8])],
    body: &[u8],
) -> Result<(), Fail> {
    out.put_pod(t::RESPOND, &p::Respond { status, flags: 0 })?;
    for (name, value) in pairs {
        out.put_pair(record::PAIR, name, value)?;
    }
    if !body.is_empty() {
        out.put(t::BODY, body)?;
    }
    out.put(t::END, b"")?;
    Ok(())
}

/// The status core's one REFUSAL (a P_RV_FAILED piece) carries.
fn refusal_status(bytes: &[u8]) -> Result<u32, Fail> {
    let refused = || Fail::refused_because(R_INVALID, "P_RV_FAILED carries no REFUSAL");
    let rec = Records::new(bytes)
        .next()
        .ok_or_else(refused)?
        .map_err(|_| refused())?;
    if rec.tag != t::REFUSAL {
        return Err(refused());
    }
    let (refusal, _text) = rec.pod_tail::<p::RefusalRec>().map_err(|_| refused())?;
    Ok(refusal.status)
}

/// The EX_MSG flags of a client message piece: TEXT, BINARY and FIN as they came.
fn message_flags(flags: u32) -> u32 {
    let mut msg = 0;
    if flags & p::P_TEXT != 0 {
        msg |= p::MSG_TEXT;
    }
    if flags & p::P_BINARY != 0 {
        msg |= p::MSG_BINARY;
    }
    if flags & p::P_FIN != 0 {
        msg |= p::MSG_FIN;
    }
    msg
}

impl Plane for RefPlane {
    type Session = Echo;

    fn request(
        &self,
        _h: &Host,
        req: &PlaneReq<'_>,
        body: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<Echo, Fail> {
        if req.route != ROUTE {
            return Err(Fail::refused_because(R_INVALID, "no such route"));
        }
        let offer = std::str::from_utf8(body.get())
            .ok()
            .filter(|offer| !offer.is_empty())
            .ok_or_else(|| {
                Fail::refused_because(R_INVALID, "the body is not a session description")
            })?;
        out.put_pod_tail(
            t::RENDEZVOUS,
            &p::RendezvousRec {
                exchange: EXCHANGE,
                flags: p::RV_ACCEPT,
            },
            offer.as_bytes(),
        )?;
        Ok(Echo { answered: false })
    }

    fn upstream(
        &self,
        _h: &Host,
        _s: &mut Echo,
        _target: &Target<'_>,
        _out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        Err(Fail::unsupported())
    }

    fn piece(
        &self,
        _h: &Host,
        s: &mut Echo,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if exchange != EXCHANGE {
            return Ok(());
        }
        let bytes = bytes.get();
        match from {
            p::FROM_CORE if flags & p::P_RENDEZVOUS != 0 && !s.answered => {
                std::str::from_utf8(bytes).map_err(|_| {
                    Fail::refused_because(R_INVALID, "the local description is not text")
                })?;
                s.answered = true;
                respond(out, CREATED, &[("content-type", ANSWER_TYPE)], bytes)
            }
            p::FROM_CORE if flags & p::P_RV_FAILED != 0 => {
                respond(out, refusal_status(bytes)?, &[], b"")?;
                out.put(t::FINISH, b"")?;
                Ok(())
            }
            p::FROM_CLIENT if s.answered && flags & (p::P_TEXT | p::P_BINARY) != 0 => {
                let (stream, payload) =
                    bytes.split_first_chunk::<STREAM_ID>().ok_or_else(|| {
                        Fail::refused_because(R_INVALID, "a message has no stream id")
                    })?;
                out.put_pod_tail(
                    t::EX_MSG,
                    &p::ExMsg {
                        exchange,
                        flags: message_flags(flags),
                        stream: u64::from_le_bytes(*stream),
                    },
                    payload,
                )?;
                Ok(())
            }
            p::FROM_CLIENT if flags & (p::P_END | p::P_ERROR) != 0 => {
                out.put(t::FINISH, b"")?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn end(&self, _h: &Host, _s: Echo, _out: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

busbar_plugin_abi::plugin!(Plane, RefPlane, name: "reference-plane");
busbar_plugin_abi::export!(PLUGIN);
