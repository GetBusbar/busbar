// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The typed plane adapter is the legacy wire, byte for byte: one plane written twice, once on the legacy `Open` +
//! `Plane` traits and records (as the rc.2 planes are) and once on `typed`, and the golden recorder's transcripts of
//! the two images (describe, check, open; request, upstream, every piece and end of a forwarded and a local
//! request; core's exhaustion; a refused request; renders; admin) are equal.

use busbar_plugin_sdk::plane::{self as words, tag as ptag, RefusalRec};
use busbar_plugin_sdk::records::{tag, Reply, U32Rec, Writer};
use busbar_plugin_test::golden::{plane as transcript, PlaneMember, PlaneOp, PlaneRequest};

const SCHEMA: &str = r#"{"type":"object","maxProperties":0}"#;
const METHODS: u64 = words::M_REQUEST
    | words::M_UPSTREAM
    | words::M_PIECE
    | words::M_END
    | words::M_RENDER
    | words::M_ADMIN;
/// The route this plane forwards (1) and the one it answers itself (2).
const FORWARDED: u32 = 1;
const LOCAL: u32 = 2;
/// The plane's one declared fact.
const FACT_DIALECT: u32 = words::FACT_KEY_FIRST;

fn opened(settings: &[u8]) -> Result<(), busbar_plugin_sdk::fail::Fail> {
    match settings {
        b"" | b"{}" => Ok(()),
        _ => Err(busbar_plugin_sdk::fail::Fail::refused_because(
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "takes no settings",
        )),
    }
}

/// Native-endian u32 words, as a record's fixed part is laid out.
fn ne_words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_ne_bytes()).collect()
}

fn no_route() -> busbar_plugin_sdk::fail::Fail {
    busbar_plugin_sdk::fail::Fail::refused_because(
        busbar_plugin_sdk::fail::refused::R_NOT_FOUND,
        "no such route",
    )
}

mod legacy {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{
        self, tag, AttemptRec, AuditRec, Forward, PlaneReq, Respond, Target,
    };
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as rtag, Out, Records, Reply, U32Rec, Writer};
    use busbar_plugin_sdk::types::Bytes;

    pub struct P;
    impl Open for P {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(P)
        }
        fn check(_h: &'static Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(super::SCHEMA).methods(super::METHODS);
            // RouteRec (route, methods, flags, auth 0), then the path; RouteCallerRec (route, class).
            d.item_parts(
                tag::D_ROUTE,
                &[&super::ne_words(&[super::FORWARDED, 1, 0, 0]), b"/v1/x"],
            );
            d.item(
                tag::D_ROUTE_CALLER,
                &super::ne_words(&[super::FORWARDED, plane::CALLER_HOLDER]),
            );
            let mut admission = Vec::new();
            for word in [super::FORWARDED, 2, 2, 1] {
                admission.extend_from_slice(&word.to_le_bytes());
            }
            admission.extend_from_slice(b"pool");
            d.item(tag::D_ROUTE_ADMISSION, &admission);
            // KeyDeclRec (key, flags), then the name.
            d.item_parts(
                tag::D_FACT_KEY,
                &[
                    &super::ne_words(&[super::FACT_DIALECT, plane::FK_TEXT]),
                    b"dialect",
                ],
            );
            d.item_text(tag::D_PROVIDER_PROTOCOL, "demo");
            d.item(tag::D_SESSION_CEILING_S, &300u64.to_le_bytes());
            d.item_nested(tag::D_METRIC_LABEL, |w| {
                w.put_text(tag::ML_SLOT, "a")?;
                w.put_text(tag::ML_WORD, "b")
            });
        }
    }

    fn status_of(bytes: &[u8]) -> Result<u32, Fail> {
        for rec in Records::new(bytes) {
            let rec = rec?;
            if rec.tag == rtag::H_STATUS {
                return Ok(rec.pod::<U32Rec>()?.value);
            }
        }
        Ok(0)
    }

    fn refusal_of(bytes: &[u8]) -> Result<(u32, Vec<u8>), Fail> {
        for rec in Records::new(bytes) {
            let rec = rec?;
            if rec.tag == tag::REFUSAL {
                let (r, text) = rec.pod_tail::<plane::RefusalRec>()?;
                return Ok((r.status, text.to_vec()));
            }
        }
        Ok((500, Vec::new()))
    }

    fn whole(out: &mut Out<'_>, status: u32, body: &[u8]) -> Result<(), Fail> {
        out.put_pod(tag::RESPOND, &Respond { status, flags: 0 })?;
        out.put_pair(rtag::PAIR, "content-type", b"text/plain")?;
        out.put(tag::BODY, body)?;
        out.put(tag::END, &[])?;
        Ok(())
    }

    impl busbar_plugin_sdk::Plane for P {
        type Session = u32;
        fn request(
            &self,
            _h: &Host,
            req: &PlaneReq<'_>,
            body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<u32, Fail> {
            match req.route {
                super::FORWARDED => {
                    out.put_pod(
                        tag::FORWARD,
                        &Forward {
                            flags: plane::FWD_STREAM,
                            _r: 0,
                        },
                    )?;
                    out.put_fact_text(plane::W_MEMBER, req.path.get())?;
                    out.put_fact(plane::W_STREAM, 1)?;
                    out.put_fact_text(super::FACT_DIALECT, "demo")?;
                    Ok(body.get().len() as u32)
                }
                super::LOCAL => {
                    whole(out, 200, body.get())?;
                    Ok(0)
                }
                _ => Err(super::no_route()),
            }
        }
        fn upstream(
            &self,
            _h: &Host,
            s: &mut u32,
            target: &Target<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if target.protocol.get() != "demo" {
                out.put_pod_tail(
                    tag::ATTEMPT,
                    &AttemptRec {
                        verdict: plane::ATT_DECLINE,
                        class: plane::FC_PROTOCOL,
                        retry_after_s: 0,
                    },
                    b"not demo",
                )?;
                return Ok(());
            }
            *s += 1;
            out.put_text(rtag::H_METHOD, "POST")?;
            out.put_text(rtag::H_PATH, "/up")?;
            out.put_pair(rtag::PAIR, "x-member", target.member.get().as_bytes())?;
            out.put(tag::UP_BODY, b"{}")?;
            Ok(())
        }
        fn piece(
            &self,
            _h: &Host,
            _s: &mut u32,
            from: u32,
            _exchange: u32,
            flags: u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let bytes = bytes.get();
            if from == plane::FROM_CORE && flags & plane::P_EXHAUSTED != 0 {
                let (status, text) = refusal_of(bytes)?;
                return whole(out, status, &text);
            }
            if flags & plane::P_HEAD != 0 {
                out.put_pod(
                    tag::RESPOND,
                    &Respond {
                        status: status_of(bytes)?,
                        flags: 0,
                    },
                )?;
            } else if flags & plane::P_BODY != 0 {
                out.put(tag::BODY, bytes)?;
            }
            if flags & plane::P_END != 0 {
                out.put(tag::END, &[])?;
            }
            Ok(())
        }
        fn end(&self, _h: &Host, s: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            out.put_ledger("input", u64::from(s) * 1_000_000)?;
            out.put_pod_tail(
                tag::AUDIT,
                &AuditRec {
                    verdict: plane::AUDIT_APPLIED,
                    action_len: 3,
                },
                b"actres",
            )?;
            Ok(())
        }
        fn render(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            what: u32,
            arg: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            match what {
                plane::RENDER_REFUSAL => {
                    let (status, text) = refusal_of(arg.get())?;
                    whole(out, status, &text)
                }
                plane::RENDER_CATALOG => {
                    out.put_pod(
                        tag::RESPOND,
                        &Respond {
                            status: 200,
                            flags: 0,
                        },
                    )?;
                    for rec in Records::new(arg.get()) {
                        let rec = rec?;
                        if rec.tag == tag::CAT_MEMBER {
                            out.put(tag::BODY, rec.text()?.as_bytes())?;
                        }
                    }
                    out.put(tag::END, &[])?;
                    Ok(())
                }
                _ => Err(Fail::unsupported()),
            }
        }
        async fn admin(&self, _h: &'static Host, op: u32, arg: ChainBytes) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            reply.put_fact(1, u64::from(op))?;
            reply.put_fact(2, arg.with(|b| b.len()) as u64)?;
            Ok(reply)
        }
    }
    busbar_plugin_sdk::plugin!(Plane, P, name: "twin");
}

mod typed {
    use busbar_plugin_sdk::plane;
    use busbar_plugin_sdk::plugin::Describe;
    use busbar_plugin_sdk::typed::plane::{
        Answer, Answers, Arg, Body, Items, Out, Piece, Plane, Req, Sink, Staged, Target,
    };
    use busbar_plugin_sdk::typed::{Ctx, Fail, Plugin};

    pub struct P;
    impl Plugin for P {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| P)
        }
        fn check(
            _cx: Ctx<'static>,
            settings: &[u8],
            _ends: &mut busbar_plugin_sdk::typed::Endpoints<'_>,
        ) -> Result<(), Fail> {
            super::opened(settings)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(super::METHODS);
            d.route(super::FORWARDED, 1, 0, "/v1/x", plane::CALLER_HOLDER);
            d.route_admission(super::FORWARDED, 2, 2, 1, "pool");
            d.fact_key(super::FACT_DIALECT, plane::FK_TEXT, "dialect");
            d.provider_protocol("demo");
            d.session_ceiling_s(300);
            d.metric_label("a", "b");
        }
    }

    fn status_of(bytes: &[u8]) -> Result<u32, Fail> {
        for answer in Answers::new(bytes) {
            if let Answer::HeadStatus(status) = answer? {
                return Ok(status);
            }
        }
        Ok(0)
    }

    fn refusal_of(bytes: &[u8]) -> Result<(u32, &[u8]), Fail> {
        for answer in Answers::new(bytes) {
            if let Answer::Refusal { status, text, .. } = answer? {
                return Ok((status, text));
            }
        }
        Ok((500, &[]))
    }

    fn whole(out: &mut impl Sink, status: u32, body: &[u8]) -> Result<(), Fail> {
        out.respond(status, 0)?;
        out.pair("content-type", b"text/plain")?;
        out.body(body)?;
        out.end()?;
        Ok(())
    }

    impl Plane for P {
        type Session = u32;
        fn request(
            &self,
            _cx: Ctx<'_>,
            req: &Req<'_>,
            body: Body<'_>,
            out: &mut Out<'_, '_>,
        ) -> Result<u32, Fail> {
            match req.route() {
                super::FORWARDED => {
                    out.forward(plane::FWD_STREAM)?;
                    out.fact_text(plane::W_MEMBER, req.path())?;
                    out.fact(plane::W_STREAM, 1)?;
                    out.fact_text(super::FACT_DIALECT, "demo")?;
                    Ok(body.get().len() as u32)
                }
                super::LOCAL => {
                    whole(out, 200, body.get())?;
                    Ok(0)
                }
                _ => Err(super::no_route()),
            }
        }
        fn upstream(
            &self,
            _cx: Ctx<'_>,
            s: &mut u32,
            target: &Target<'_>,
            out: &mut Out<'_, '_>,
        ) -> Result<(), Fail> {
            if target.protocol() != "demo" {
                out.attempt(plane::ATT_DECLINE, plane::FC_PROTOCOL, 0, "not demo")?;
                return Ok(());
            }
            *s += 1;
            out.method("POST")?;
            out.path("/up")?;
            out.pair("x-member", target.member().as_bytes())?;
            out.up_body(b"{}")?;
            Ok(())
        }
        fn piece(
            &self,
            _cx: Ctx<'_>,
            _s: &mut u32,
            p: Piece<'_>,
            out: &mut Out<'_, '_>,
        ) -> Result<(), Fail> {
            if p.from == plane::FROM_CORE && p.flags & plane::P_EXHAUSTED != 0 {
                let (status, text) = refusal_of(p.bytes)?;
                return whole(out, status, text);
            }
            if p.flags & plane::P_HEAD != 0 {
                out.respond(status_of(p.bytes)?, 0)?;
            } else if p.flags & plane::P_BODY != 0 {
                out.body(p.bytes)?;
            }
            if p.flags & plane::P_END != 0 {
                out.end()?;
            }
            Ok(())
        }
        fn end(&self, _cx: Ctx<'_>, s: u32, out: &mut Out<'_, '_>) -> Result<(), Fail> {
            out.ledger("input", u64::from(s) * 1_000_000)?;
            out.audit(plane::AUDIT_APPLIED, "act", "res")?;
            Ok(())
        }
        fn render(
            &self,
            _cx: Ctx<'_>,
            _req: &Req<'_>,
            what: u32,
            arg: &[u8],
            out: &mut Out<'_, '_>,
        ) -> Result<(), Fail> {
            match what {
                plane::RENDER_REFUSAL => {
                    let (status, text) = refusal_of(arg)?;
                    whole(out, status, text)
                }
                plane::RENDER_CATALOG => {
                    out.respond(200, 0)?;
                    for answer in Answers::new(arg) {
                        if let Answer::CatMember(name) = answer? {
                            out.body(name.as_bytes())?;
                        }
                    }
                    out.end()?;
                    Ok(())
                }
                _ => Err(Fail::unsupported()),
            }
        }
        async fn admin(
            &self,
            _cx: Ctx<'static>,
            op: u32,
            arg: Arg,
            out: &mut Staged,
        ) -> Result<(), Fail> {
            out.fact(1, u64::from(op))?;
            out.fact(2, arg.with(|b| b.len()) as u64)?;
            Ok(())
        }
    }
    busbar_plugin_sdk::typed_plugin!(Plane, P, name: "twin");
}

fn head(status: u32) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod(
        tag::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .expect("status");
    r.put_pair(tag::PAIR, "content-type", b"application/json")
        .expect("pair");
    r.as_bytes().to_vec()
}

fn refusal(status: u32, text: &str) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod_tail(
        ptag::REFUSAL,
        &RefusalRec { status, code: 0 },
        text.as_bytes(),
    )
    .expect("refusal");
    r.as_bytes().to_vec()
}

fn members(names: &[&str]) -> Vec<u8> {
    let mut r = Reply::new();
    for name in names {
        r.put_text(ptag::CAT_MEMBER, name).expect("member");
    }
    r.as_bytes().to_vec()
}

const REQ: PlaneRequest<'static> = PlaneRequest {
    route: FORWARDED,
    flags: 0,
    auth: words::CALLER_HOLDER,
    method: "POST",
    path: "/v1/x",
    query: "",
    headers: &[("content-type", b"application/json")],
    body: br#"{"q":1}"#,
};

const DEMO: PlaneMember<'static> = PlaneMember {
    attempt: 1,
    flags: 0,
    protocol: "demo",
    member: "m1",
    upstream: "u",
    provider: "{}",
};

fn scenarios() -> Vec<(&'static str, Vec<PlaneOp<'static>>)> {
    use words::{FROM_CORE, FROM_UPSTREAM, P_BODY, P_END, P_EXHAUSTED, P_HEAD};
    vec![
        (
            "forwarded",
            vec![
                PlaneOp::Request(REQ),
                PlaneOp::Upstream(DEMO),
                PlaneOp::Piece(FROM_UPSTREAM, 0, P_HEAD, head(200)),
                PlaneOp::Piece(FROM_UPSTREAM, 0, P_BODY, b"hel".to_vec()),
                PlaneOp::Piece(FROM_UPSTREAM, 0, P_BODY | P_END, b"lo".to_vec()),
                PlaneOp::End,
            ],
        ),
        (
            "declined_then_exhausted",
            vec![
                PlaneOp::Request(REQ),
                PlaneOp::Upstream(PlaneMember {
                    protocol: "other",
                    ..DEMO
                }),
                PlaneOp::Piece(FROM_CORE, 0, P_EXHAUSTED, refusal(503, "no member")),
                PlaneOp::End,
            ],
        ),
        (
            "local",
            vec![
                PlaneOp::Request(PlaneRequest {
                    route: LOCAL,
                    ..REQ
                }),
                PlaneOp::End,
            ],
        ),
        (
            "refused",
            vec![PlaneOp::Request(PlaneRequest { route: 9, ..REQ })],
        ),
        (
            "render",
            vec![
                PlaneOp::Render(REQ, words::RENDER_REFUSAL, refusal(403, "not for you")),
                PlaneOp::Render(REQ, words::RENDER_CATALOG, members(&["m1", "m2"])),
                PlaneOp::Render(REQ, 99, Vec::new()),
            ],
        ),
        (
            "admin",
            vec![
                PlaneOp::Admin(words::ADMIN_TICK, Vec::new()),
                PlaneOp::Admin(words::ADMIN_CARRIER_END, 7u64.to_le_bytes().to_vec()),
            ],
        ),
    ]
}

#[test]
fn a_typed_plane_is_the_legacy_wire_byte_for_byte() {
    let legacy = transcript(&legacy::PLUGIN, b"{}", &scenarios());
    let typed = transcript(&typed::PLUGIN, b"{}", &scenarios());
    assert!(
        legacy.lines().count() >= 3 + 6 + 4 + 2 + 1 + 3 + 2,
        "every crossing is recorded:\n{legacy}"
    );
    assert_eq!(typed, legacy);
    assert_eq!(
        transcript(&typed::PLUGIN, br#"{"x":1}"#, &[]),
        transcript(&legacy::PLUGIN, br#"{"x":1}"#, &[]),
        "a refused open"
    );
}
