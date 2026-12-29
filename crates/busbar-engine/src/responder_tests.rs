// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `D_RESPONDER` end-to-end tests through `busbar_host::admit`, `Chain::open`, and `Node::serve`.

use busbar_config::Member;
use busbar_host::carriers::{Exchange, Request, Respond};
use busbar_plugin_sdk::auth::{self, AuthReq};
use busbar_plugin_sdk::codes::route::METHOD_OPTIONS;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport as t;
use busbar_plugin_sdk::Auth;

use crate::{Chain, Node};

const ALLOWED_ORIGIN: &[u8] = b"https://app.example";

struct CorsResponder;

impl Open for CorsResponder {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_VERIFY);
        d.schema(r#"{"type":"object"}"#);
        d.item(
            auth::tag::D_RESPONDER,
            &u64::from(METHOD_OPTIONS).to_le_bytes(),
        );
    }
}

impl Auth for CorsResponder {
    fn verify(&self, _h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let headers = req.headers.get();
        let origin = headers
            .iter()
            .find(|h| h.name.get().eq_ignore_ascii_case("origin"))
            .map(|h| h.value.get());
        if origin != Some(ALLOWED_ORIGIN) {
            return Err(Fail::refused(auth::NOT_MINE));
        }
        out.put_pair(
            auth::tag::RSP_FIELD,
            "access-control-allow-origin",
            ALLOWED_ORIGIN,
        )?;
        let preflight = req.method.get() == "OPTIONS"
            && headers.iter().any(|h| {
                h.name
                    .get()
                    .eq_ignore_ascii_case("access-control-request-method")
            });
        if preflight {
            out.put_pair(
                auth::tag::RSP_FIELD,
                "access-control-allow-methods",
                b"POST",
            )?;
            out.put_pair(
                auth::tag::RSP_FIELD,
                "vary",
                b"origin, access-control-request-method",
            )?;
            out.put_pod(auth::tag::RSP_STATUS, &U32Rec { value: 204, _r: 0 })?;
        } else {
            out.put_pair(
                auth::tag::RSP_FIELD,
                "access-control-expose-headers",
                b"x-vercel-ai-ui-message-stream",
            )?;
            out.put_pair(auth::tag::RSP_FIELD, "vary", b"origin")?;
        }
        Ok(())
    }
}

busbar_plugin_sdk::plugin!(Auth, CorsResponder, name: "engine-fixture-cors");

#[derive(Default)]
struct Capture {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Capture {
    fn values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

impl Respond for Capture {
    fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let mut idx = 0;
        if pieces & t::E_HEAD != 0 {
            if let Some(head) = parts.get(idx) {
                for rec in Records::new(head).flatten() {
                    if rec.tag == g::H_STATUS {
                        if let Ok(code) = rec.pod::<U32Rec>() {
                            self.status = u16::try_from(code.value).unwrap_or(0);
                        }
                    } else if rec.tag == g::PAIR {
                        if let Ok((name, value)) = rec.pair() {
                            self.headers.push((
                                name.to_owned(),
                                String::from_utf8_lossy(value).into_owned(),
                            ));
                        }
                    }
                }
            }
            idx += 1;
        }
        if pieces & t::E_BODY != 0 {
            if let Some(chunk) = parts.get(idx) {
                self.body.extend_from_slice(chunk);
            }
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn cut(&mut self) {}
}

fn cors_provider() -> Member {
    Member::Provider {
        name: "cors".to_owned(),
        module: "engine-fixture-cors".to_owned(),
        settings: Some("{}".to_owned().into()),
    }
}

fn open_chain(members: &[Member]) -> Chain {
    let linked = busbar_host::Linked {
        alias: "engine-fixture-cors",
        plugin: &PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("cors fixture admitted");
    let (chain, _) = Chain::open(&[image], members, None, None, &|_| 0).expect("chain opens");
    chain
}

fn make_request(method: &str, path: &str, headers: &[(&str, &[u8])]) -> Request {
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, method).expect("method fits");
    head.put_text(g::H_PATH, path).expect("path fits");
    for (name, value) in headers {
        head.put_pair(g::PAIR, name, value).expect("header fits");
    }
    Request {
        head: head.as_bytes().to_vec(),
        ..Request::default()
    }
}

fn serve(chain: Chain, req: &Request) -> Capture {
    let node = Node::default().authenticating(chain);
    let mut cap = Capture::default();
    busbar_host::carriers::complete(node.serve(req, &mut cap)).expect("runtime");
    cap
}

#[test]
fn options_preflight_short_circuits_204_with_cors_headers() {
    let chain = open_chain(&[cors_provider(), Member::Anonymous]);
    let req = make_request(
        "OPTIONS",
        "/v1/ag-ui/weather",
        &[
            ("origin", ALLOWED_ORIGIN),
            ("access-control-request-method", b"POST"),
        ],
    );
    let out = serve(chain, &req);
    assert_eq!(
        out.status, 204,
        "preflight must answer responder RSP_STATUS"
    );
    assert!(out.body.is_empty(), "204 preflight carries no body");
    assert!(
        out.values("content-length").is_empty(),
        "204 preflight carries no content-length"
    );
    assert_eq!(
        out.values("access-control-allow-origin"),
        vec!["https://app.example"]
    );
    assert_eq!(out.values("access-control-allow-methods"), vec!["POST"]);
    assert_eq!(
        out.values("vary"),
        vec!["origin, access-control-request-method"]
    );
}

#[test]
fn non_preflight_stamps_401_and_404_and_never_identifies() {
    // Responder + keys: unauthenticated POST must return 401 (never 503) stamped with CORS headers.
    let chain = open_chain(&[cors_provider(), Member::Keys]);
    let req = make_request("POST", "/v1/ag-ui/weather", &[("origin", ALLOWED_ORIGIN)]);
    let out = serve(chain, &req);
    assert_eq!(out.status, 401);
    assert_eq!(
        out.values("access-control-allow-origin"),
        vec!["https://app.example"]
    );
    assert_eq!(
        out.values("access-control-expose-headers"),
        vec!["x-vercel-ai-ui-message-stream"]
    );
    assert_eq!(out.values("vary"), vec!["origin"]);

    // Responder alone admits nobody (401 with CORS headers).
    let alone = open_chain(&[cors_provider()]);
    let out = serve(alone, &req);
    assert_eq!(out.status, 401, "a responder-only chain admits nobody");
    assert_eq!(
        out.values("access-control-allow-origin"),
        vec!["https://app.example"]
    );

    // Unallowed origin receives NOT_MINE: normal 404 on [cors, anonymous] without CORS headers.
    let open = open_chain(&[cors_provider(), Member::Anonymous]);
    let evil = make_request(
        "OPTIONS",
        "/v1/ag-ui/weather",
        &[
            ("origin", b"https://evil.example"),
            ("access-control-request-method", b"POST"),
        ],
    );
    let out = serve(open, &evil);
    assert_eq!(out.status, 404);
    assert!(out.values("access-control-allow-origin").is_empty());
}

mod auth_402_settle_and_hook_tests {

    use std::sync::Arc;

    use busbar_config::Member;
    use busbar_host::carriers::{Exchange, Request, Respond};
    use busbar_host::egress::Accept;
    use busbar_host::kinds::{Plane as HostPlane, Transport as HostTransport};
    use busbar_host::mint::{Minter, Spec};
    use busbar_host::needs::Opening;
    use busbar_plugin_sdk::auth::{self, tag as atag};
    use busbar_plugin_sdk::codes::route::METHOD_POST;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::hook::{self, tag as htag, Verdict as HookVerdict};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer as _};
    use busbar_plugin_sdk::transport::{self as t, ConnInfo};
    use busbar_plugin_sdk::{Auth, Hook, Plane, Transport};

    use crate::hooks::{HookRuntime, RouteView};
    use crate::snapshot::{Route, Snapshot};
    use crate::{Chain, Node, Serving};

    /// Auth fixture exercising `M_VERIFY_IO`, `FB_SETTLE`, structured 402 challenges, `RSP_FIELD` on OK,
    /// `SETTLE_CTX`, `SETTLE_FIELD`, and fail-closed `settle` 402 override.
    struct PaymentAuth;

    impl Open for PaymentAuth {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(auth::M_VERIFY_IO | auth::M_OUTBOUND);
            d.facts(auth::FB_SETTLE);
            d.schema(r#"{"type":"object"}"#);
            d.item_text(atag::D_OUTBOUND_STYLE, "x402");
            d.item_parts(
                atag::D_STYLE_FLAGS,
                &[&auth::STYLE_OUTBOUND_CHALLENGE.to_le_bytes(), b"x402"],
            );
            d.item_parts(
                atag::D_CHALLENGE_STATUS,
                &[&402u32.to_le_bytes(), &0u32.to_le_bytes()],
            );
        }
    }

    impl Auth for PaymentAuth {
        async fn verify_io(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let mut is_settle = false;
            let mut settle_status = 0u32;
            let mut settle_ctx = Vec::new();
            let mut payment_sig: Option<String> = None;

            req.with(|raw| {
                for rec in Records::new(raw).flatten() {
                    match rec.tag {
                        atag::S_STATUS => {
                            is_settle = true;
                            settle_status = rec.pod::<U32Rec>().map_or(0, |s| s.value);
                        }
                        atag::S_CONTEXT => settle_ctx = rec.body.to_vec(),
                        g::PAIR => {
                            if let Ok((name, value)) = rec.pair() {
                                if name.eq_ignore_ascii_case("payment-signature") {
                                    payment_sig =
                                        std::str::from_utf8(value).ok().map(str::to_owned);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            });

            let mut reply = Reply::new();
            if is_settle {
                if settle_ctx == b"fail-settle" && (200..300).contains(&settle_status) {
                    reply.put_pod(atag::CHALLENGE_STATUS, &U32Rec { value: 402, _r: 0 })?;
                    reply.put_pair(atag::CHALLENGE_FIELD, "payment-required", b"retry-settle")?;
                    reply.put_pair(atag::CHALLENGE_FIELD, "cache-control", b"private, no-store")?;
                    reply.put(atag::CHALLENGE_BODY, br#"{"error":"settlement_refused"}"#)?;
                    return Ok(reply);
                }
                let receipt = format!(
                    "settled:{settle_status}:{}",
                    String::from_utf8_lossy(&settle_ctx)
                );
                reply.put_pair(atag::SETTLE_FIELD, "payment-response", receipt.as_bytes())?;
                reply.put_pair(atag::SETTLE_FIELD, "vary", b"payment-signature")?;
                return Ok(reply);
            }

            match payment_sig.as_deref() {
                Some("valid-pay") | Some("fail-settle") => {
                    let ctx = payment_sig.as_deref().unwrap_or_default();
                    reply.put_text(g::ID_SUBJECT, "payer-1")?;
                    reply.put_pair(atag::RSP_FIELD, "x-payment-verified", b"yes")?;
                    reply.put(atag::SETTLE_CTX, ctx.as_bytes())?;
                    Ok(reply)
                }
                _ => {
                    // 4 KiB PAYMENT-REQUIRED payload exercises >256B and >1024B header support.
                    let big_challenge = "P".repeat(4096);
                    reply.put_pod(atag::CHALLENGE_STATUS, &U32Rec { value: 402, _r: 0 })?;
                    reply.put_pair(
                        atag::CHALLENGE_FIELD,
                        "payment-required",
                        big_challenge.as_bytes(),
                    )?;
                    reply.put_pair(atag::CHALLENGE_FIELD, "cache-control", b"private, no-store")?;
                    reply.put(atag::CHALLENGE_BODY, br#"{"error":"payment_required"}"#)?;
                    Ok(reply)
                }
            }
        }

        async fn outbound(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let mut status = 0u32;
            let mut required = Vec::new();
            req.with(|raw| {
                for rec in Records::new(raw).flatten() {
                    match rec.tag {
                        atag::O_CHALLENGE_STATUS => {
                            status = rec.pod::<U32Rec>().map_or(0, |s| s.value);
                        }
                        atag::O_CHALLENGE => {
                            if let Ok((name, value)) = rec.pair() {
                                if name.eq_ignore_ascii_case("payment-required") {
                                    required = value.to_vec();
                                }
                            }
                        }
                        _ => {}
                    }
                }
            });
            let mut reply = Reply::new();
            let sig = format!("sig:{status}:{}", String::from_utf8_lossy(&required));
            reply.put_pair(atag::SET_HEADER, "payment-signature", sig.as_bytes())?;
            Ok(reply)
        }
    }

    busbar_plugin_sdk::plugin!(Auth, PaymentAuth, name: "engine-fixture-payment-auth");

    mod echo_transport {
        use super::*;

        pub struct Idle;

        impl Open for Idle {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Idle)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        impl Transport for Idle {
            type Session = Idle;

            fn begin(
                &self,
                _h: &Host,
                _conn: &ConnInfo<'_>,
                _out: &mut Out<'_>,
            ) -> Result<Idle, Fail> {
                Ok(Idle)
            }
        }

        busbar_plugin_sdk::plugin!(Transport, Idle, name: "engine-payment-idle-transport");
    }

    mod echo_plane {
        use super::*;

        pub struct Echo;

        impl Open for Echo {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Echo)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                let route = p::RouteRec {
                    route: 1,
                    methods: METHOD_POST,
                    flags: 0,
                    auth: p::CALLER_HOLDER,
                };
                d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                    .schema(r#"{"type":"object"}"#)
                    .item_text(pt::D_ROOT_TERM, "paid")
                    .item_parts(
                        pt::D_ROUTE,
                        &[
                            &route.route.to_le_bytes(),
                            &route.methods.to_le_bytes(),
                            &route.flags.to_le_bytes(),
                            &route.auth.to_le_bytes(),
                            b"/v1/paid",
                        ],
                    );
            }
        }

        impl Plane for Echo {
            type Session = ();

            fn request(
                &self,
                _h: &Host,
                _req: &PlaneReq<'_>,
                _body: busbar_plugin_sdk::types::Bytes<'_>,
                out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                out.put_pod(
                    pt::RESPOND,
                    &p::Respond {
                        status: 200,
                        flags: 0,
                    },
                )?;
                out.put_pair(g::PAIR, "content-type", b"application/json")?;
                out.put(pt::BODY, br#"{"answer":42}"#)?;
                out.put(pt::END, b"")?;
                Ok(())
            }

            fn upstream(
                &self,
                _h: &Host,
                _s: &mut (),
                _target: &Target<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }

            fn piece(
                &self,
                _h: &Host,
                _s: &mut (),
                _from: u32,
                _exchange: u32,
                _flags: u32,
                _bytes: busbar_plugin_sdk::types::Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }

            fn end(&self, _h: &Host, _s: (), _out: &mut Out<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Plane, Echo, name: "engine-payment-echo-plane");
    }

    #[derive(Default)]
    struct Capture {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Capture {
        fn value(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    impl Respond for Capture {
        fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
            let mut idx = 0;
            if pieces & t::E_HEAD != 0 {
                if let Some(head) = parts.get(idx) {
                    for rec in Records::new(head).flatten() {
                        if rec.tag == g::H_STATUS {
                            if let Ok(code) = rec.pod::<U32Rec>() {
                                self.status = u16::try_from(code.value).unwrap_or(0);
                            }
                        } else if rec.tag == g::PAIR {
                            if let Ok((name, value)) = rec.pair() {
                                self.headers.push((
                                    name.to_owned(),
                                    String::from_utf8_lossy(value).into_owned(),
                                ));
                            }
                        }
                    }
                }
                idx += 1;
            }
            if pieces & t::E_BODY != 0 {
                if let Some(chunk) = parts.get(idx) {
                    self.body.extend_from_slice(chunk);
                }
            }
            Ok(())
        }

        async fn flush(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn cut(&mut self) {}
    }

    fn payment_node() -> Node {
        let auth_image = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-fixture-payment-auth",
                plugin: &PLUGIN,
            },
            0,
        )
        .expect("admit payment auth");
        let member = Member::Provider {
            name: "x402".to_owned(),
            module: "engine-fixture-payment-auth".to_owned(),
            settings: Some("{}".to_owned().into()),
        };
        let (chain, _) = Chain::open(&[auth_image], &[member], None, None, &|_| 0).expect("chain");

        let tr_image = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-payment-idle-transport",
                plugin: &echo_transport::PLUGIN,
            },
            0,
        )
        .expect("admit transport");
        let transport = HostTransport::open(&tr_image, "pay-tr").expect("open transport");

        let pl_image = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-payment-echo-plane",
                plugin: &echo_plane::PLUGIN,
            },
            0,
        )
        .expect("admit plane");
        let plane =
            HostPlane::open(&pl_image, "pay-pl", b"{}", None, Accept::default()).expect("plane");

        let snap = Snapshot {
            term: "paid".into(),
            routes: vec![Route {
                id: 1,
                methods: METHOD_POST,
                caller: p::CALLER_HOLDER,
                pattern: "/v1/paid".into(),
                ..Route::default()
            }],
            ..Snapshot::default()
        };
        let serving = Serving::new(snap, plane, Arc::new(transport));
        Node::new(vec![serving]).authenticating(chain)
    }

    fn req(method: &str, path: &str, headers: &[(&str, &[u8])]) -> Request {
        let mut head = Reply::new();
        head.put_text(g::H_METHOD, method).expect("method");
        head.put_text(g::H_PATH, path).expect("path");
        for (name, value) in headers {
            head.put_pair(g::PAIR, name, value).expect("header");
        }
        Request {
            head: head.as_bytes().to_vec(),
            ..Request::default()
        }
    }

    #[test]
    fn verify_io_returns_402_challenge_with_large_payment_header_and_json_body() {
        let node = payment_node();
        let mut cap = Capture::default();
        busbar_host::carriers::complete(node.serve(&req("POST", "/v1/paid", &[]), &mut cap))
            .expect("runtime");
        assert_eq!(cap.status, 402);
        assert_eq!(cap.value("payment-required").map(str::len), Some(4096));
        assert_eq!(cap.value("cache-control"), Some("private, no-store"));
        assert_eq!(cap.value("content-type"), Some("application/json"));
        assert_eq!(cap.body, br#"{"error":"payment_required"}"#);

        // HEAD responses preserve 402 + headers with empty body.
        let mut head_cap = Capture::default();
        busbar_host::carriers::complete(node.serve(&req("HEAD", "/v1/paid", &[]), &mut head_cap))
            .expect("runtime");
        assert_eq!(head_cap.status, 402);
        assert!(head_cap.body.is_empty());
    }

    #[test]
    fn verify_io_with_settle_attaches_payment_response_headers_and_rsp_fields() {
        let node = payment_node();
        let mut cap = Capture::default();
        busbar_host::carriers::complete(node.serve(
            &req("POST", "/v1/paid", &[("payment-signature", b"valid-pay")]),
            &mut cap,
        ))
        .expect("runtime");
        assert_eq!(cap.status, 200);
        assert_eq!(cap.body, br#"{"answer":42}"#);
        assert_eq!(cap.value("x-payment-verified"), Some("yes"));
        assert_eq!(cap.value("payment-response"), Some("settled:200:valid-pay"));
        assert_eq!(cap.value("vary"), Some("payment-signature"));
    }

    #[test]
    fn settle_challenge_override_replaces_uncommitted_200_with_402() {
        let node = payment_node();
        let mut cap = Capture::default();
        busbar_host::carriers::complete(node.serve(
            &req("POST", "/v1/paid", &[("payment-signature", b"fail-settle")]),
            &mut cap,
        ))
        .expect("runtime");
        assert_eq!(cap.status, 402);
        assert_eq!(cap.value("payment-required"), Some("retry-settle"));
        assert_eq!(cap.body, br#"{"error":"settlement_refused"}"#);
    }

    #[test]
    fn outbound_challenge_minter_signs_for_402_and_respects_declared_statuses() {
        let auth_image = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-fixture-payment-auth",
                plugin: &PLUGIN,
            },
            0,
        )
        .expect("admit");
        let tr_image = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-payment-idle-transport",
                plugin: &echo_transport::PLUGIN,
            },
            0,
        )
        .expect("admit tr");
        let transport = Arc::new(HostTransport::open(&tr_image, "out-tr").expect("tr"));
        let base_cfg = busbar_config::load::read("config_version: 1\nlisten: 127.0.0.1:8080\n")
            .expect("base config");
        let outbound = Arc::new(base_cfg.outbound);
        let spec = Spec {
            provider: "paid-upstream",
            style: "x402",
            config: Some("{}"),
            ..Spec::default()
        };
        let minter = Minter::open(&[auth_image], spec, transport, outbound, None).expect("minter");
        assert!(minter.outbound_challenge());
        assert!(minter.handles_outbound_challenge(402));
        assert!(!minter.handles_outbound_challenge(401));

        let challenge_hdrs = [("payment-required", &b"pay-req-abc"[..])];
        let (headers, _query) = busbar_host::carriers::complete(minter.sign_for_challenge(
            ("POST", "https://paid.example/v1/item"),
            &[],
            b"{}",
            None,
            (402, &challenge_hdrs),
            ("paid", "m1", "https://paid.example"),
        ))
        .expect("runtime")
        .expect("signed challenge");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0.as_ref(), "payment-signature");
        assert_eq!(headers[0].1.as_slice(), b"sig:402:pay-req-abc");
    }

    struct HeaderRejectHook;

    impl Open for HeaderRejectHook {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(hook::M_ON);
            d.schema(r#"{"type":"object"}"#);
            d.item_parts(
                htag::D_POINTS,
                &[
                    &(1u32 << hook::POINT_ROUTE).to_le_bytes(),
                    &0u32.to_le_bytes(),
                ],
            );
        }
    }

    impl Hook for HeaderRejectHook {
        fn on(
            &self,
            _h: &Host,
            _p: u32,
            _view: busbar_plugin_sdk::types::Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            out.put_pod(
                htag::VERDICT,
                &HookVerdict {
                    verb: hook::VERB_REJECT,
                    reject_status: 503,
                },
            )?;
            out.put_pair(htag::RSP_HEADER, "retry-after", b"7")?;
            out.put_pair(htag::RSP_HEADER, "x-load-shed", b"1")?;
            Ok(())
        }
    }

    mod header_reject_hook_fx {
        use super::*;
        busbar_plugin_sdk::plugin!(Hook, HeaderRejectHook, name: "engine-fixture-header-reject-hook");
    }

    #[test]
    fn hook_verb_reject_carries_503_and_rsp_headers_into_engine() {
        let image = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-fixture-header-reject-hook",
                plugin: &header_reject_hook_fx::PLUGIN,
            },
            0,
        )
        .expect("admit hook");
        let tr_image = busbar_host::admit(
            busbar_host::Linked {
                alias: "engine-payment-idle-transport",
                plugin: &echo_transport::PLUGIN,
            },
            1,
        )
        .expect("admit tr");
        let transport = Arc::new(HostTransport::open(&tr_image, "hook-tr").expect("tr"));
        let cfg = "config_version: 1\nlisten: 127.0.0.1:8080\nauth:\n  chain: [anonymous]\nhooks:\n  shed:\n    module: engine-fixture-header-reject-hook\n    kind: gate\n    phase: [request]\n    on_error: fail_closed\n";
        let settled = busbar_config::load::read(cfg).expect("settled");
        assert!(settled.refusals.is_empty(), "{:?}", settled.refusals);
        let opening = Opening::new(transport, Arc::new(settled.outbound.clone()), None);
        let hooks = HookRuntime::open(&[image], &settled, &opening, None).expect("open hooks");
        let rv = RouteView {
            candidates: &[],
            signals: &[],
            content: None,
            project_facts: &[],
            project_fields: &[],
            child: None,
            group: None,
            skip_gates: None,
            identity: None,
            order: &[],
        };
        let mut eligible = vec![0usize];
        let err = busbar_host::carriers::complete(hooks.rank_route(
            (None, &["shed"]),
            &rv,
            &mut eligible,
        ))
        .expect("runtime")
        .expect_err("must reject");
        assert_eq!(err.status, 503);
        assert_eq!(
            err.headers,
            vec![
                ("retry-after".to_owned(), b"7".to_vec()),
                ("x-load-shed".to_owned(), b"1".to_vec()),
            ]
        );
    }
}
