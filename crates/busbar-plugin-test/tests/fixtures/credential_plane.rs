// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A dropped-in plane using the same credential interface as a serving plane.
//! Return the id and signed bearer only in the mint request's response body.

#![forbid(unsafe_code)]

use busbar_contract::abi::transport::route::METHOD_POST;
use busbar_plugin_abi::fail::{refused::R_INVALID, Fail};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::{need_status, ChainBytes};
use busbar_plugin_abi::plane::{self as p, tag as t, PlaneReq, Target};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag, Out, Records, Reply, Writer};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::vocab::route1::{self, Has};
use busbar_plugin_abi::Plane;
use busbar_ports::codec::plane::{credential_mint, credential_revoke};

pub struct CredentialPlane;
const MINT: u32 = 1;
const REVOKE: u32 = 2;
const READ: u32 = 3;
const UNBOUND: u32 = 4;
const WRITE: u32 = 5;

impl Open for CredentialPlane {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#)
            .item_text(t::D_ROOT_TERM, "credentialproof")
            .item_text(t::D_CHECKED_KIND, "entry");
        for (route, path) in [
            (MINT, "/proof/mint"),
            (REVOKE, "/proof/revoke"),
            (READ, "/proof/read"),
            (WRITE, "/proof/write"),
            (UNBOUND, "/proof/unbound"),
        ] {
            let mut items = Reply::new();
            route1::write_route(
                &mut items,
                &p::RouteRec {
                    route,
                    methods: METHOD_POST,
                    flags: 0,
                    auth: 0,
                },
                path,
                &p::RouteAdmissionRec {
                    route,
                    scope: p::SCOPE_NONE,
                    money: if route == UNBOUND {
                        p::MONEY_NONE
                    } else {
                        p::MONEY_UNIT
                    },
                    callers: p::CALLERS_SHARED,
                },
                "",
                if route == UNBOUND {
                    p::CALLER_ANYONE
                } else {
                    p::CALLER_HOLDER
                },
                Has::default(),
            )
            .expect("fixture route");
            for rec in Records::new(items.as_bytes()).flatten() {
                d.item(rec.tag, rec.body);
            }
        }
    }
}

fn response(out: &mut Out<'_>, status: u32, body: &[&[u8]]) -> Result<(), Fail> {
    out.put_pod(t::RESPOND, &p::Respond { status, flags: 0 })?;
    if !body.is_empty() {
        out.put_parts(t::BODY, body)?;
    }
    out.put(t::END, &[])?;
    Ok(())
}

impl Plane for CredentialPlane {
    type Session = u32;
    fn request(
        &self,
        _h: &Host,
        req: &PlaneReq<'_>,
        body: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<u32, Fail> {
        match req.route {
            MINT | UNBOUND => credential_mint(out, req.route, body.get())?,
            REVOKE => credential_revoke(
                out,
                req.route,
                std::str::from_utf8(body.get()).map_err(|_| Fail::refused(R_INVALID))?,
            )?,
            READ | WRITE => {
                let grant = if req.route == READ {
                    "entry:read"
                } else {
                    "entry:write"
                };
                out.put_pod_tail(
                    t::ENTITLE,
                    &p::EntitleRec {
                        check: req.route,
                        _r: 0,
                    },
                    grant.as_bytes(),
                )?;
            }
            _ => return Err(Fail::refused(R_INVALID)),
        }
        Ok(req.route)
    }
    fn upstream(
        &self,
        _h: &Host,
        _s: &mut u32,
        _target: &Target<'_>,
        _out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        Err(Fail::unsupported())
    }
    fn piece(
        &self,
        _h: &Host,
        route: &mut u32,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if (from, exchange) != (p::FROM_CORE, 0) {
            return Err(Fail::refused(R_INVALID));
        }
        let invalid = || Fail::refused(R_INVALID);
        let mut records = Records::new(bytes.get());
        let rec = records.next().ok_or_else(invalid)??;
        if records.next().is_some() {
            return Err(invalid());
        }
        if matches!(*route, READ | WRITE) {
            if flags != p::P_ENTITLE || rec.tag != t::ENTITLE_ANS {
                return Err(invalid());
            }
            let answer = rec.pod::<p::EntitleAns>()?;
            return match (answer.check == *route, answer.granted) {
                (true, 1) => response(out, 200, &[b"admitted"]),
                (true, 0) => response(out, 403, &[b"scope denied"]),
                _ => Err(invalid()),
            };
        }
        let (answer, tail) = rec.pod_tail::<p::CredentialAns>()?;
        if flags != p::P_CREDENTIAL || rec.tag != t::CREDENTIAL_ANS || answer.check != *route {
            return Err(invalid());
        }
        match (answer.status, *route) {
            (need_status::OK, MINT) => {
                let mut pair = Records::new(tail);
                let rec = pair.next().ok_or_else(invalid)??;
                if rec.tag != tag::PAIR || answer.exp == 0 || pair.next().is_some() {
                    return Err(invalid());
                }
                let (id, token) = rec.pair()?;
                response(out, 200, &[id.as_bytes(), b"\n", token])
            }
            (need_status::OK, REVOKE) if tail.is_empty() && answer.exp == 0 => {
                response(out, 204, &[])
            }
            (need_status::ABSENT, REVOKE) if tail.is_empty() && answer.exp == 0 => {
                response(out, 404, &[])
            }
            (need_status::DENIED, _) if tail.is_empty() && answer.exp == 0 => {
                response(out, 403, &[b"credential denied"])
            }
            _ => Err(invalid()),
        }
    }
    fn end(&self, _h: &Host, _s: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

busbar_plugin_abi::plugin!(Plane, CredentialPlane, former_names: "credentialproof", name: "credential-proof-plane");
busbar_plugin_abi::export!(PLUGIN);
