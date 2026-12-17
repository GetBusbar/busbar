// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A4 `D_RESPONDER` end-to-end tests through `busbar_host::admit`, `Chain::open`, and `Node::serve`.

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
