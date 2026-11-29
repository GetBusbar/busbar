// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The typed auth adapter is the legacy wire, byte for byte: each pair below is one image written twice, once on the
//! legacy `Open` + `Auth` traits and records (as the rc.2 plugins are) and once on `typed`, and the golden
//! recorder's transcripts of the two (describe, check, open, every verify and async call) are equal. The typed side
//! also holds fail-closed: an empty subject is refused, never admitted.

use busbar_plugin_sdk::auth::{self as aw, tag as atag};
use busbar_plugin_sdk::records::{Reply, Writer, tag};
use busbar_plugin_test::golden::{AuthCall, auth as transcript};

const SCHEMA: &str = r#"{"type":"object"}"#;
const ENDPOINT: &str = "https://idp.example/authorize";

fn opened(settings: &[u8]) -> Result<(), busbar_plugin_sdk::fail::Fail> {
    match settings {
        b"" | b"{}" => Ok(()),
        _ => Err(busbar_plugin_sdk::fail::Fail::refused_because(
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "takes no settings",
        )),
    }
}

/// What a verifier sees in a bearer line, shared by both twins.
enum Seen {
    None,
    Ok,
    Lookup,
    Empty,
    Bad,
}
fn seen(line: Option<&[u8]>, issued: &[u8]) -> Seen {
    match line {
        None => Seen::None,
        Some(b"Bearer good") => Seen::Ok,
        Some(b"Bearer issued") if issued.is_empty() => Seen::Lookup,
        Some(b"Bearer issued") => Seen::Ok,
        Some(b"Bearer empty") => Seen::Empty,
        Some(_) => Seen::Bad,
    }
}

mod legacy_verify {
    use busbar_plugin_sdk::Auth;
    use busbar_plugin_sdk::auth::{self, AuthReq, tag as atag};
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Writer, tag};

    pub struct Src;
    impl Open for Src {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(Src)
        }
        fn check(_h: &'static Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(auth::M_VERIFY | auth::M_OUTBOUND)
                .facts(auth::FB_NEEDS_BODY | auth::FB_PASSTHROUGH)
                .schema(super::SCHEMA)
                .secret_path("/credential");
            d.item_pod_nested(
                atag::D_CARRIER,
                &auth::CarrierRec {
                    place: auth::CF_HEADER,
                    flags: 0,
                },
                |n| {
                    n.put_text(atag::DC_FIELD, "authorization")?;
                    n.put_text(atag::DC_SCHEME, "Bearer")
                },
            );
            d.item_pod_nested(
                atag::D_CARRIER,
                &auth::CarrierRec {
                    place: auth::CF_HEADER,
                    flags: auth::CF_PROOF,
                },
                |n| n.put_text(atag::DC_FIELD, "dpop"),
            );
            d.item(atag::D_BODY_MAX, &4096u64.to_ne_bytes());
            d.item_text(atag::D_ISSUED_KIND, "twin-key");
            d.item_pod_nested(
                atag::D_ISSUED_SHAPE,
                &auth::IssuedShapeRec {
                    id_len: 20,
                    secret_len: 40,
                },
                |n| {
                    for t in ["TW", "ABC", "xyz"] {
                        n.put_text(tag::TEXT, t)?;
                    }
                    Ok(())
                },
            );
            for style in ["one", "two"] {
                d.item_text(atag::D_OUTBOUND_STYLE, style);
                d.item_parts(
                    atag::D_STYLE_FLAGS,
                    &[&auth::STYLE_PER_REQUEST.to_le_bytes(), style.as_bytes()],
                );
            }
            d.item_nested(atag::D_STYLE_SCHEMA, |n| {
                n.put_text(tag::TEXT, "one")?;
                n.put_text(tag::TEXT, super::SCHEMA)
            });
        }
    }
    impl Auth for Src {
        fn verify(&self, _h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            let line = req
                .headers
                .get()
                .iter()
                .find(|p| p.name.get() == "authorization")
                .map(|p| p.value.get());
            match super::seen(line, req.issued.get()) {
                super::Seen::None => Err(Fail::refused(auth::NOT_MINE)),
                super::Seen::Bad => {
                    Err(Fail::refused_because(auth::BAD_CREDENTIAL, "no such token"))
                }
                super::Seen::Empty => {
                    Err(Fail::refused_because(auth::BAD_CREDENTIAL, "empty subject"))
                }
                super::Seen::Lookup => Ok(out.put_text(atag::ISSUED_WANTED, "TWabc")?),
                super::Seen::Ok => {
                    out.put_text(tag::ID_SUBJECT, "alice")?;
                    out.put_text(tag::ID_GROUP, "admins")?;
                    out.put_pair(tag::ID_CLAIM, "scope", b"read")?;
                    out.put_text(atag::STRIP, "dpop")?;
                    out.put_fact(auth::F_CACHE_S, 0)?;
                    out.put_fact(auth::F_EXPIRES_AT_S, req.now_s + 60)?;
                    out.put_fact(auth::VF_LIVE_UNTIL, req.now_s + 60)?;
                    out.put_fact_text(auth::VF_AUDIENCE, "api")?;
                    out.put_fact(auth::VF_BOUND, 1)?;
                    out.put_pod_tail(atag::REPLAY, &auth::ReplayRec { ttl_s: 300 }, b"jti-1")?;
                    Ok(())
                }
            }
        }
    }
    busbar_plugin_sdk::plugin!(Auth, Src, name: "twin");
}

mod typed_verify {
    use busbar_plugin_sdk::typed::auth::{
        Answer, Auth, Deny, DescribeAuth, Facts, Methods, Now, Request, Style, Verdict,
    };
    use busbar_plugin_sdk::typed::{Ctx, Describe, Endpoints, Fail, Plugin};

    pub struct Src;
    impl Plugin for Src {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| Src)
        }
        fn check(
            _cx: Ctx<'static>,
            settings: &[u8],
            _ends: &mut Endpoints<'_>,
        ) -> Result<(), Fail> {
            super::opened(settings)
        }
        fn describe(d: &mut Describe<'_>) {
            d.secret_path("/credential");
            d.carrier("authorization", Some("Bearer"), false)
                .carrier("dpop", None, true)
                .body_max(4096)
                .issued("twin-key", 20, 40, ["TW", "ABC", "xyz"]);
            for style in ["one", "two"] {
                d.outbound_style(style)
                    .style_flags(style, Style::PER_REQUEST);
            }
            d.style_schema("one", super::SCHEMA);
        }
    }
    impl Auth for Src {
        const METHODS: Methods = Methods::VERIFY.and(Methods::OUTBOUND);
        const FACTS: Facts = Facts::NEEDS_BODY.and(Facts::PASSTHROUGH);
        fn verify<'w>(
            &self,
            _cx: Ctx<'_>,
            req: &Request<'_>,
            v: Verdict<'w, Now<'_>>,
        ) -> Result<Answer<'w>, Fail> {
            let line = req
                .headers()
                .find(|h| h.name == "authorization")
                .map(|h| h.value);
            let subject = match super::seen(line, req.issued) {
                super::Seen::None => return Err(Deny::NotMine.into()),
                super::Seen::Bad => return Err(Deny::BadCredential.because("no such token")),
                super::Seen::Lookup => return v.lookup("TWabc"),
                // The typed sink refuses an empty subject itself: fail-closed by construction.
                super::Seen::Empty => "",
                super::Seen::Ok => "alice",
            };
            let mut id = v.allow(subject)?;
            id.group("admins")?;
            id.claim("scope", b"read")?;
            id.strip("dpop")?;
            id.cache_s(0)?;
            id.expires_at_s(req.now_s + 60)?;
            id.live_until_s(req.now_s + 60)?;
            id.audience("api")?;
            id.bound()?;
            id.replay("jti-1", 300)?;
            Ok(id.done())
        }
    }
    busbar_plugin_sdk::typed_plugin!(Auth, Src, name: "twin");
}

mod legacy_async {
    use busbar_plugin_sdk::Auth;
    use busbar_plugin_sdk::auth::{self, tag as atag};
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Full, Out, Records, Reply, U32Rec, Writer, settled, tag};

    fn find(bytes: &[u8], want: u16) -> Option<&[u8]> {
        Records::new(bytes)
            .map_while(Result::ok)
            .find(|r| r.tag == want)
            .map(|r| r.body)
    }

    pub struct Src;
    impl Open for Src {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(Src)
        }
        fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
            settled::config(w, b"{}")?;
            w.put_text(atag::AUTHORIZATION_ENDPOINT, super::ENDPOINT)
        }
        fn check(_h: &'static Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(
                auth::M_VERIFY_IO
                    | auth::M_LOGIN
                    | auth::M_OUTBOUND
                    | auth::M_REFRESH
                    | auth::M_SERVE
                    | auth::M_FRAME,
            )
            .facts(auth::FB_LOGIN_REDIRECT)
            .schema(super::SCHEMA);
        }
    }
    impl Auth for Src {
        async fn verify_io(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let line = req.with(|b| {
                Records::new(b)
                    .map_while(Result::ok)
                    .filter(|r| r.tag == tag::PAIR)
                    .filter_map(|r| r.pair().ok())
                    .find(|(n, _)| *n == "authorization")
                    .map(|(_, v)| v.to_vec())
            });
            let mut reply = Reply::new();
            match line.as_deref() {
                Some(b"Bearer good") => {
                    reply.put_text(tag::ID_SUBJECT, "bob")?;
                    reply.put_fact(auth::F_CACHE_S, 30)?;
                    Ok(reply)
                }
                Some(_) => Err(Fail::refused(auth::KEYS_STALE)),
                None => Err(Fail::refused(auth::NOT_MINE)),
            }
        }
        async fn login(
            &self,
            _h: &'static Host,
            step: u32,
            input: ChainBytes,
        ) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            match step {
                auth::LOGIN_BEGIN => {
                    let key = input.with(|b| {
                        find(b, atag::L_STATE_KEY)
                            .map(<[u8]>::to_vec)
                            .unwrap_or_default()
                    });
                    reply.put_text(atag::REDIRECT, super::ENDPOINT)?;
                    reply.put(atag::STATE, &key)?;
                }
                auth::LOGIN_COMPLETE => {
                    reply.put_text(tag::ID_SUBJECT, "carol")?;
                    reply.put_text(tag::ID_GROUP, "staff")?;
                }
                _ => {
                    let connect = input.with(|b| find(b, atag::L_CONNECT).is_some());
                    if !connect {
                        return Err(Fail::refused(auth::SECURITY_CHECK));
                    }
                    reply.put(atag::GRANT, b"grant")?;
                }
            }
            Ok(reply)
        }
        async fn outbound(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let url = req.with(|b| find(b, atag::O_URL).map(<[u8]>::to_vec).unwrap_or_default());
            let mut reply = Reply::new();
            reply.put_pair(atag::SET_HEADER, "x-signed", &url)?;
            reply.put_pair(atag::SET_QUERY, "sig", b"1")?;
            reply.put_fact(auth::F_CACHE_S, 0)?;
            reply.put(atag::CHAIN_SEED, b"seed")?;
            Ok(reply)
        }
        async fn frame(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let (payload, chain) = req.with(|b| {
                (
                    find(b, atag::FR_PAYLOAD)
                        .map(<[u8]>::to_vec)
                        .unwrap_or_default(),
                    find(b, atag::FR_CHAIN)
                        .map(<[u8]>::to_vec)
                        .unwrap_or_default(),
                )
            });
            let mut reply = Reply::new();
            reply.put_parts(atag::FR_OUT, &[b"[", &payload, b"]"])?;
            reply.put(atag::FR_CHAIN_NEXT, &chain)?;
            Ok(reply)
        }
        async fn serve(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let path = req.with(|b| {
                find(b, atag::Q_PATH)
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default()
            });
            let mut reply = Reply::new();
            reply.put_pod(atag::SV_STATUS, &U32Rec { value: 201, _r: 0 })?;
            reply.put_pair(atag::SV_HEADER, "content-type", b"application/scim+json")?;
            reply.put(atag::SV_BODY, &path)?;
            Ok(reply)
        }
        async fn refresh(&self, _h: &'static Host) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            reply.put_fact(auth::F_NEXT_REFRESH_S, 3600)?;
            Ok(reply)
        }
    }
    busbar_plugin_sdk::plugin!(Auth, Src, name: "twin");
}

mod typed_async {
    use busbar_plugin_sdk::typed::auth::{
        Answer, Auth, Deny, Facts, FrameIn, Framed, Input, Later, Login, LoginIn, Methods,
        Outbound, OutboundIn, Refreshed, Request, ServeIn, Served, Step, Verdict,
    };
    use busbar_plugin_sdk::typed::{Ctx, Endpoints, Fail, Full, Plugin, Settled};

    pub struct Src;
    impl Plugin for Src {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| Src)
        }
        fn check(
            _cx: Ctx<'static>,
            settings: &[u8],
            _ends: &mut Endpoints<'_>,
        ) -> Result<(), Fail> {
            super::opened(settings)
        }
        fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
            out.config(b"{}")
        }
    }
    impl Auth for Src {
        const METHODS: Methods = Methods::VERIFY_IO
            .and(Methods::LOGIN)
            .and(Methods::OUTBOUND)
            .and(Methods::REFRESH)
            .and(Methods::SERVE)
            .and(Methods::FRAME);
        const FACTS: Facts = Facts::LOGIN_REDIRECT;

        fn authorization_endpoint(&self) -> Option<&str> {
            Some(super::ENDPOINT)
        }
        async fn verify_io<'w>(
            &self,
            _cx: Ctx<'static>,
            req: Input<Request<'_>>,
            v: Verdict<'w, Later>,
        ) -> Result<Answer<'w>, Fail> {
            let good = req.read(|r| {
                r.headers()
                    .find(|h| h.name == "authorization")
                    .map(|h| h.value == b"Bearer good")
            });
            match good {
                Some(true) => {
                    let mut id = v.allow("bob")?;
                    id.cache_s(30)?;
                    Ok(id.done())
                }
                Some(false) => Err(Deny::KeysStale.into()),
                None => Err(Deny::NotMine.into()),
            }
        }
        async fn login<'w>(
            &self,
            _cx: Ctx<'static>,
            step: Step,
            input: Input<LoginIn<'_>>,
            out: Login<'w, Later>,
        ) -> Result<Answer<'w>, Fail> {
            match step {
                Step::Begin => {
                    let key = input.read(|i| i.state_key().unwrap_or_default().as_bytes().to_vec());
                    out.redirect(super::ENDPOINT, &key)
                }
                Step::Complete => {
                    let mut id = out.allow("carol")?;
                    id.group("staff")?;
                    Ok(id.done())
                }
                Step::Credential | Step::Other(_) => {
                    if input.read(|i| i.connect().is_none()) {
                        return Err(Deny::SecurityCheck.into());
                    }
                    out.grant(b"grant")
                }
            }
        }
        async fn outbound(
            &self,
            _cx: Ctx<'static>,
            req: Input<OutboundIn<'_>>,
            out: &mut Outbound<'_>,
        ) -> Result<(), Fail> {
            req.read(|r| out.header("x-signed", r.url().as_bytes()))?;
            out.query("sig", b"1")?;
            out.cache_s(0)?;
            out.chain_seed(b"seed")?;
            Ok(())
        }
        async fn frame(
            &self,
            _cx: Ctx<'static>,
            req: Input<FrameIn<'_>>,
            out: &mut Framed<'_>,
        ) -> Result<(), Fail> {
            req.read(|r| {
                out.out(&[b"[", r.payload(), b"]"])?;
                out.chain_next(r.chain())
            })?;
            Ok(())
        }
        async fn serve(
            &self,
            _cx: Ctx<'static>,
            req: Input<ServeIn<'_>>,
            out: &mut Served<'_>,
        ) -> Result<(), Fail> {
            out.status(201)?;
            out.header("content-type", b"application/scim+json")?;
            req.read(|r| out.body(r.path().as_bytes()))?;
            Ok(())
        }
        async fn refresh(&self, _cx: Ctx<'static>, out: &mut Refreshed<'_>) -> Result<(), Fail> {
            out.next_refresh_s(3600)?;
            Ok(())
        }
    }
    busbar_plugin_sdk::typed_plugin!(Auth, Src, name: "twin");
}

/// A responder (a CORS-style image): fields and a status, never a subject.
mod legacy_responder {
    use busbar_plugin_sdk::Auth;
    use busbar_plugin_sdk::auth::{self, AuthReq, tag as atag};
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, U32Rec, Writer};

    pub struct Src;
    impl Open for Src {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(Src)
        }
        fn check(_h: &'static Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(auth::M_VERIFY)
                .schema(super::SCHEMA)
                .item(atag::D_RESPONDER, &(1u64 << 6).to_le_bytes());
        }
    }
    impl Auth for Src {
        fn verify(&self, _h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            out.put_pair(atag::RSP_FIELD, "vary", b"origin")?;
            if req.method.get() == "OPTIONS" {
                out.put_pod(atag::RSP_STATUS, &U32Rec { value: 204, _r: 0 })?;
            }
            Ok(())
        }
    }
    busbar_plugin_sdk::plugin!(Auth, Src, name: "twin");
}

mod typed_responder {
    use busbar_plugin_sdk::typed::auth::{
        Answer, Auth, DescribeAuth, Methods, Now, Request, Verdict,
    };
    use busbar_plugin_sdk::typed::{Ctx, Describe, Endpoints, Fail, Plugin};

    pub struct Src;
    impl Plugin for Src {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| Src)
        }
        fn check(
            _cx: Ctx<'static>,
            settings: &[u8],
            _ends: &mut Endpoints<'_>,
        ) -> Result<(), Fail> {
            super::opened(settings)
        }
        fn describe(d: &mut Describe<'_>) {
            d.responder(1 << 6);
        }
    }
    impl Auth for Src {
        const METHODS: Methods = Methods::VERIFY;
        fn verify<'w>(
            &self,
            _cx: Ctx<'_>,
            req: &Request<'_>,
            v: Verdict<'w, Now<'_>>,
        ) -> Result<Answer<'w>, Fail> {
            let mut r = v.respond();
            r.field("vary", b"origin")?;
            if req.method == "OPTIONS" {
                return r.status(204);
            }
            Ok(r.done())
        }
    }
    busbar_plugin_sdk::typed_plugin!(Auth, Src, name: "twin");
}

fn records(
    fill: impl FnOnce(&mut Reply) -> Result<(), busbar_plugin_sdk::records::Full>,
) -> Vec<u8> {
    let mut r = Reply::new();
    fill(&mut r).expect("request records");
    r.as_bytes().to_vec()
}

fn verify<'a>(
    method: &'a str,
    headers: &'a [(&'a str, &'a [u8])],
    issued: &'a [u8],
    flags: u32,
) -> AuthCall<'a> {
    AuthCall::Verify {
        method,
        path: "/v1/x",
        authority: "api.example",
        headers,
        body: b"{}",
        issued,
        flags,
        now_s: 1_700_000_000,
    }
}

const GOOD: &[(&str, &[u8])] = &[("authorization", b"Bearer good"), ("dpop", b"proof")];
const BAD: &[(&str, &[u8])] = &[("authorization", b"Bearer nope")];
const ISSUED: &[(&str, &[u8])] = &[("authorization", b"Bearer issued")];
const EMPTY: &[(&str, &[u8])] = &[("authorization", b"Bearer empty")];

#[test]
fn a_typed_verifier_is_the_legacy_wire_byte_for_byte() {
    let calls = [
        verify("GET", GOOD, b"", 0),
        verify("GET", &[], b"", 0),
        verify("GET", BAD, b"", 0),
        verify("GET", ISSUED, b"", 0),
        verify("GET", ISSUED, b"secret", aw::REQ_ISSUED_LOOKED_UP),
        verify("GET", EMPTY, b"", 0),
    ];
    let legacy = transcript(&legacy_verify::PLUGIN, b"{}", &calls, |_| Vec::new());
    let typed = transcript(&typed_verify::PLUGIN, b"{}", &calls, |_| Vec::new());
    assert_eq!(typed, legacy);
    let refused = transcript(&typed_verify::PLUGIN, br#"{"x":1}"#, &[], |_| Vec::new());
    assert_eq!(
        refused,
        transcript(&legacy_verify::PLUGIN, br#"{"x":1}"#, &[], |_| Vec::new())
    );
}

#[test]
fn a_typed_responder_is_the_legacy_wire_byte_for_byte() {
    let calls = [verify("OPTIONS", &[], b"", 0), verify("GET", &[], b"", 0)];
    let legacy = transcript(&legacy_responder::PLUGIN, b"{}", &calls, |_| Vec::new());
    let typed = transcript(&typed_responder::PLUGIN, b"{}", &calls, |_| Vec::new());
    assert_eq!(typed, legacy);
}

#[test]
fn typed_async_methods_are_the_legacy_wire_byte_for_byte() {
    let header = |value: &'static [u8]| {
        records(move |r| {
            r.put_text(atag::Q_METHOD, "GET")?;
            r.put_text(atag::Q_PATH, "/")?;
            r.put_pair(tag::PAIR, "authorization", value)?;
            r.put_fact(aw::F_NOW_S, 1)
        })
    };
    let calls = [
        AuthCall::VerifyIo(header(b"Bearer good")),
        AuthCall::VerifyIo(header(b"Bearer stale")),
        AuthCall::VerifyIo(records(|r| r.put_text(atag::Q_METHOD, "GET"))),
        AuthCall::Login(
            aw::LOGIN_BEGIN,
            records(|r| r.put_text(atag::L_STATE_KEY, "k-1")),
        ),
        AuthCall::Login(
            aw::LOGIN_COMPLETE,
            records(|r| r.put(atag::L_STATE, b"k-1")),
        ),
        AuthCall::Login(
            aw::LOGIN_CREDENTIAL,
            records(|r| r.put_text(atag::L_CONNECT, "up")),
        ),
        AuthCall::Login(aw::LOGIN_CREDENTIAL, Vec::new()),
        AuthCall::Outbound(records(|r| {
            r.put_text(atag::O_METHOD, "POST")?;
            r.put_text(atag::O_URL, "https://up.example/a")
        })),
        AuthCall::Frame(records(|r| {
            r.put(atag::FR_CHAIN, b"c0")?;
            r.put(atag::FR_PAYLOAD, b"msg")
        })),
        AuthCall::Serve(records(|r| r.put_text(atag::Q_PATH, "/Users"))),
        AuthCall::Refresh,
    ];
    let legacy = transcript(&legacy_async::PLUGIN, b"{}", &calls, |_| Vec::new());
    let typed = transcript(&typed_async::PLUGIN, b"{}", &calls, |_| Vec::new());
    assert_eq!(typed, legacy);
}
