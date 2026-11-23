// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A WebSocket caller drives exchange zero on the configured HTTP member group.
//! The group can retry on a 503 before the caller has committed to the 101.

#![forbid(unsafe_code)]

use busbar_contract::abi::transport::route::METHOD_GET;
use busbar_plugin_abi::fail::{refused::R_INVALID, Fail};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plane::{self as p, tag as t, PlaneReq, Target};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag as head, Out, Records, Reply, U32Rec, Writer};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::vocab::route1::{self, Has};
use busbar_plugin_abi::Plane;

pub struct OpenBodyPlane;

impl Open for OpenBodyPlane {
    async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }

    fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#)
            .item_text(t::D_ROOT_TERM, "framing")
            .upstream_path("/members/*")
            .item_text(t::D_GROUP_PATH, "/groups/*");
        let mut route = Reply::new();
        route1::write_route(
            &mut route,
            &p::RouteRec {
                route: 1,
                methods: METHOD_GET,
                flags: p::ROUTE_UPGRADE,
                auth: 0,
            },
            "/framing",
            &p::RouteAdmissionRec {
                route: 1,
                scope: p::SCOPE_WALK,
                money: p::MONEY_UNIT,
                callers: p::CALLERS_SHARED,
            },
            "framing",
            p::CALLER_HOLDER,
            Has {
                upstream: true,
                method_get: METHOD_GET,
                ..Has::default()
            },
        )
        .expect("the fixture declares a scoped upgrade route");
        for rec in Records::new(route.as_bytes()) {
            let rec = rec.expect("encoded route record");
            d.item(rec.tag, rec.body);
        }
    }
}

fn message(out: &mut Out<'_>, flags: u32, payload: &[u8]) -> Result<(), Fail> {
    out.put_pod_tail(t::UP_MSG, &p::MsgRec { flags, _r: 0 }, payload)?;
    Ok(())
}

impl Plane for OpenBodyPlane {
    type Session = Vec<u8>;

    fn request(
        &self,
        _: &Host,
        _: &PlaneReq<'_>,
        _: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<Self::Session, Fail> {
        out.put_pod(
            t::FORWARD,
            &p::Forward {
                flags: p::FWD_STREAM,
                _r: 0,
            },
        )?;
        out.put_fact_text(p::W_MEMBER, "session")?;
        out.put_fact(p::W_STREAM, 1)?;
        Ok(Vec::new())
    }

    fn upstream(
        &self,
        _: &Host,
        _: &mut Self::Session,
        _: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        out.put_pod(
            t::UP_CARRIER,
            &p::UpCarrier {
                carrier: p::CARRIER_HTTP,
                outbound: p::OUTBOUND_DEFAULT,
            },
        )?;
        out.put_text(head::H_METHOD, "POST")?;
        out.put_text(head::H_PATH, "/stream")?;
        out.put(t::UP_OPEN, &[])?;
        out.put(t::UP_BODY, b"opening")?;
        message(out, p::MSG_BINARY | p::MSG_FIN, b"queued-one")?;
        message(out, p::MSG_BINARY | p::MSG_FIN, b"queued-two")
    }

    fn piece(
        &self,
        _: &Host,
        pending: &mut Self::Session,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if exchange != 0 {
            return Err(Fail::refused(R_INVALID));
        }
        match from {
            p::FROM_UPSTREAM if flags & p::P_HEAD != 0 => {
                let status = Records::new(bytes.get())
                    .next()
                    .and_then(Result::ok)
                    .filter(|r| r.tag == head::H_STATUS)
                    .and_then(|r| r.pod::<U32Rec>().ok())
                    .ok_or_else(|| Fail::refused(R_INVALID))?;
                match status.value {
                    200 => out.put_pod(
                        t::RESPOND,
                        &p::Respond {
                            status: 101,
                            flags: 0,
                        },
                    )?,
                    503 => out.put_pod(
                        t::ATTEMPT,
                        &p::AttemptRec {
                            verdict: p::ATT_RETRY,
                            class: p::FC_SERVER,
                            retry_after_s: 0,
                        },
                    )?,
                    _ => return Err(Fail::refused(R_INVALID)),
                }
            }
            p::FROM_CLIENT if flags & p::P_END != 0 => out.put(t::UP_END, &[])?,
            p::FROM_CLIENT if flags & (p::P_TEXT | p::P_BINARY) != 0 => {
                pending.extend_from_slice(bytes.get());
                if flags & p::P_FIN != 0 {
                    let whole = std::mem::take(pending);
                    if whole.as_slice() == b"cut" {
                        // Leave the caller connected so only UP_CUT can cause the observed reset.
                        out.put(t::UP_CUT, &[])?;
                    } else {
                        let kind = if flags & p::P_TEXT != 0 {
                            p::MSG_TEXT
                        } else {
                            p::MSG_BINARY
                        };
                        message(out, kind | p::MSG_FIN, &whole)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn end(&self, _: &Host, _: Self::Session, _: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

busbar_plugin_abi::plugin!(Plane, OpenBodyPlane, former_names: "framing", name: "open-body-plane");
busbar_plugin_abi::export!(PLUGIN);
