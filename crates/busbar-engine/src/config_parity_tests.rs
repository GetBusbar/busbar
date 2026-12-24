// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression tests for 1.5.5 config parity:
//! - Provider `subject` (JWT-bearer)
//! - Provider `health.timeout_secs` (active probe timeout)

use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use busbar_host::egress::Accept;
use busbar_host::kinds::{Plane, Transport};
use busbar_host::{admit, Linked};
use busbar_plugin_sdk::auth::{self as a, tag as at};
use busbar_plugin_sdk::codes::route::METHOD_POST;
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport::{self as tp, tag as tt, ConnInfo, StreamFlow};
use busbar_plugin_sdk::types::{Bytes, Slice};
use busbar_plugin_sdk::vocab::route1::{self, Has};
use busbar_plugin_sdk::{Auth as AuthTrait, Plane as PlaneTrait, Transport as TransportTrait};

use crate::snapshot::Snapshot;
use crate::{Node, Serving};

mod parity_http1 {
    use super::*;

    pub struct ParityHttp1;

    pub struct Sess {
        next_stream: u64,
    }

    fn full<T>(_: T) -> Fail {
        Fail::failed(failed::F_LIMIT)
    }

    impl Open for ParityHttp1 {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_OFFER)
                .facts(tp::FB_CLIENT)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl TransportTrait for ParityHttp1 {
        type Session = Sess;

        fn begin(&self, _h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Sess, Fail> {
            if conn.role != tp::ROLE_CLIENT {
                return Err(Fail::refused(refused::R_UNSUPPORTED));
            }
            out.put_pod(
                tt::SESSION,
                &tp::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )
            .map_err(full)?;
            Ok(Sess { next_stream: 1 })
        }

        fn ingest(
            &self,
            _h: &Host,
            _s: &mut Sess,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            out.put_pod(
                tt::TAKEN,
                &U32Rec {
                    value: u32::try_from(bytes.get().len()).unwrap_or(u32::MAX),
                    _r: 0,
                },
            )
            .map_err(full)?;
            Ok(())
        }

        fn emit(
            &self,
            _h: &Host,
            s: &mut Sess,
            stream: u64,
            pieces: u32,
            _arg: u32,
            _credit: u64,
            parts: Slice<'_, Bytes<'_>>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let (true, Some(head_bytes)) = (
                pieces & tp::E_HEAD != 0 && stream == 0,
                parts.get().first().copied(),
            ) else {
                return Ok(());
            };
            let (mut method, mut path, mut authority) = ("GET", "/", "");
            for rec in Records::new(head_bytes.get()).flatten() {
                match rec.tag {
                    g::H_METHOD => method = rec.text().unwrap_or("GET"),
                    g::H_PATH => path = rec.text().unwrap_or("/"),
                    g::H_AUTHORITY => authority = rec.text().unwrap_or(""),
                    _ => {}
                }
            }
            let id = s.next_stream;
            s.next_stream += 1;
            out.put_pod(tt::STREAM_OPENED, &StreamFlow { stream: id })
                .map_err(full)?;
            let req_head = format!(
                "{method} {path} HTTP/1.1\r\nhost: {authority}\r\nconnection: close\r\n\r\n"
            );
            out.put_pod_tail(
                tt::WIRE_PART,
                &tp::WirePart {
                    stream: id,
                    class: tp::WIRE_CONTROL,
                    _r: 0,
                },
                req_head.as_bytes(),
            )
            .map_err(full)?;
            if pieces & tp::E_END != 0 {
                out.put_pod(
                    tt::WIRE_END,
                    &tp::WireEnd {
                        stream: id,
                        how: tp::END_FLUSH,
                        arg: 0,
                    },
                )
                .map_err(full)?;
            }
            Ok(())
        }

        fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            match role {
                tp::ROLE_CLIENT => out.put_text(tt::ALPN, "http/1.1").map_err(full),
                tp::ROLE_SERVER => Ok(()),
                _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
            }
        }
    }

    busbar_plugin_sdk::plugin!(Transport, ParityHttp1, name: "parity-http1");
}

mod parity_plane {
    use super::*;

    const ROUTE: u32 = 1;

    pub struct ParityPlane;

    #[derive(Default)]
    pub struct Sess;

    impl Open for ParityPlane {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(p::REQUIRED | p::M_PROBE)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "sets")
                .item_text(pt::D_PROVIDER_PROTOCOL, "anthropic");
            let mut route = Reply::new();
            route1::write_route(
                &mut route,
                &p::RouteRec {
                    route: ROUTE,
                    methods: METHOD_POST,
                    flags: 0,
                    auth: 0,
                },
                "/v1/parity",
                &p::RouteAdmissionRec {
                    route: ROUTE,
                    scope: p::SCOPE_WALK,
                    money: p::MONEY_NONE,
                    callers: p::CALLERS_SHARED,
                },
                "sets",
                p::CALLER_HOLDER,
                Has {
                    upstream: true,
                    ..Has::default()
                },
            )
            .expect("route encodes");
            for rec in Records::new(route.as_bytes()).flatten() {
                d.item(rec.tag, rec.body);
            }
        }
    }

    impl PlaneTrait for ParityPlane {
        type Session = Sess;

        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<Sess, Fail> {
            out.put_pod(pt::FORWARD, &p::Forward { flags: 0, _r: 0 })?;
            out.put_fact_text(p::W_MEMBER, "tiered")?;
            Ok(Sess)
        }

        fn upstream(
            &self,
            _h: &Host,
            _sess: &mut Sess,
            _target: &Target<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            out.put_pod(
                pt::UP_CARRIER,
                &p::UpCarrier {
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_NONE,
                },
            )?;
            out.put_text(g::H_METHOD, "POST")?;
            out.put_text(g::H_PATH, "/v1/parity")?;
            Ok(())
        }

        fn piece(
            &self,
            _h: &Host,
            _sess: &mut Sess,
            _from: u32,
            _exchange: u32,
            _flags: u32,
            _bytes: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn end(&self, _h: &Host, _sess: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn probe(&self, _h: &Host, _target: &Target<'_>, out: &mut Out<'_>) -> Result<Sess, Fail> {
            out.put_pod(
                pt::UP_CARRIER,
                &p::UpCarrier {
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_NONE,
                },
            )?;
            out.put_text(g::H_METHOD, "GET")?;
            out.put_text(g::H_PATH, "/health")?;
            Ok(Sess)
        }
    }

    busbar_plugin_sdk::plugin!(Plane, ParityPlane, name: "parity-plane");
}

static JWT_OPEN_CONFIG: Mutex<Option<String>> = Mutex::new(None);

mod jwt_spy_auth {
    use super::*;

    pub struct JwtSpyAuth;

    impl Open for JwtSpyAuth {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            let raw = config.with(|b| String::from_utf8_lossy(b).into_owned());
            *crate::lock_of(&JWT_OPEN_CONFIG) = Some(raw);
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(a::M_OUTBOUND);
            d.schema(r#"{"type":"object"}"#);
            d.item_text(at::D_OUTBOUND_STYLE, "jwt-bearer");
        }
    }

    impl AuthTrait for JwtSpyAuth {
        async fn outbound(&self, _h: &'static Host, _req: ChainBytes) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            reply.put_pair(at::SET_HEADER, "authorization", b"Bearer tok")?;
            reply.put_fact(a::F_CACHE_S, 60)?;
            Ok(reply)
        }
    }

    busbar_plugin_sdk::plugin!(Auth, JwtSpyAuth, name: "parity-jwt-spy");
}

#[test]
fn provider_subject_is_forwarded_to_jwt_bearer_outbound_minter() {
    *crate::lock_of(&JWT_OPEN_CONFIG) = None;
    let cfg = "\
config_version: 1
auth:
  chain: [anonymous]
providers:
  gworkspace:
    protocol: anthropic
    base_url: \"https://api.example\"
    auth: jwt-bearer
    token_url: \"https://oauth2.googleapis.com/token\"
    scope: \"https://www.googleapis.com/auth/cloud-platform\"
    subject: \"svc-user@corp.example\"
    api_key: none
sets:
  models:
    m1: { provider: gworkspace }
";
    let settled = busbar_config::load::read(cfg).expect("settles");
    let tx_img = admit(
        Linked {
            alias: "parity-http1",
            plugin: &parity_http1::PLUGIN,
        },
        310,
    )
    .expect("admit transport");
    let transport = Arc::new(Transport::open(&tx_img, "listen").expect("open transport"));
    let auth_img = admit(
        Linked {
            alias: "parity-jwt-spy",
            plugin: &jwt_spy_auth::PLUGIN,
        },
        311,
    )
    .expect("admit auth");
    let plane_img = admit(
        Linked {
            alias: "parity-plane",
            plugin: &parity_plane::PLUGIN,
        },
        312,
    )
    .expect("admit plane");
    let plane =
        Plane::open(&plane_img, "sets", b"{}", None, Accept::default()).expect("open plane");
    let spec = busbar_config::Plane {
        term: "sets".into(),
        protocols: vec!["anthropic".into()],
        members: vec!["/models/*".into()],
        ..busbar_config::Plane::default()
    };
    let snapshot =
        Snapshot::compile(&settled, Some(&spec), plane.describe()).expect("compile snapshot");
    assert_eq!(snapshot.members.len(), 1, "fixture must configure a member");
    let minters = crate::snapshot::minters_with(
        &[auth_img],
        &settled,
        &snapshot,
        &transport,
        None,
        None,
        None,
    )
    .expect("minters open");
    assert_eq!(minters.len(), 1);
    assert!(minters[0].is_some());

    let opened = crate::lock_of(&JWT_OPEN_CONFIG)
        .clone()
        .expect("jwt-bearer minter opened");
    assert!(
        opened.contains("\"subject\":\"svc-user@corp.example\""),
        "expected subject in outbound jwt-bearer settings, got: {opened}"
    );
}

#[test]
fn provider_health_timeout_secs_bounds_active_probe() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((_sock, _)) => {
                    accepted_tx.send(Instant::now()).expect("report probe");
                    thread::sleep(Duration::from_secs(4));
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("accept probe: {e}"),
            }
        }
    });

    let cfg = format!(
        "\
config_version: 1
auth:
  chain: [anonymous]
providers:
  stalling:
    protocol: anthropic
    base_url: \"http://127.0.0.1:{port}\"
    api_key: \"probe-test-key\"
    auth: bearer
    allow_private: true
    insecure_transport:
      accept: [plaintext]
      reason: \"probe timeout parity test\"
    health:
      mode: active
      interval_secs: 1
      timeout_secs: 1
sets:
  models:
    m1: {{ provider: stalling }}
"
    );
    let settled = busbar_config::load::read(&cfg).expect("settles");
    let tx_img = admit(
        Linked {
            alias: "parity-http1",
            plugin: &parity_http1::PLUGIN,
        },
        313,
    )
    .expect("admit transport");
    let transport = Arc::new(Transport::open(&tx_img, "listen").expect("open transport"));
    let plane_img = admit(
        Linked {
            alias: "parity-plane",
            plugin: &parity_plane::PLUGIN,
        },
        314,
    )
    .expect("admit plane");
    let plane =
        Plane::open(&plane_img, "sets", b"{}", None, Accept::default()).expect("open plane");
    let spec = busbar_config::Plane {
        term: "sets".into(),
        protocols: vec!["anthropic".into()],
        members: vec!["/models/*".into()],
        ..busbar_config::Plane::default()
    };
    let snapshot =
        Snapshot::compile(&settled, Some(&spec), plane.describe()).expect("compile snapshot");
    assert_eq!(snapshot.members.len(), 1, "fixture must configure a member");
    let serving = Serving::new(snapshot, plane, transport);
    let node = Arc::new(Node::new(vec![serving]));
    let running = crate::probe::start(&node).expect("start prober");

    let deadline = Instant::now() + Duration::from_millis(3200);
    let mut marked_unhealthy = false;
    while Instant::now() < deadline {
        let servings = node.servings();
        if !servings[0].lane_usable(0) {
            marked_unhealthy = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    node.stop();
    running.stop();
    let accepted_at = accepted_rx.try_recv().expect("probe must reach upstream");
    let probe_elapsed = accepted_at.elapsed();
    server.join().expect("upstream server finishes");
    assert!(
        probe_elapsed >= Duration::from_millis(900),
        "probe failed before its timeout"
    );

    assert!(
        marked_unhealthy,
        "health.timeout_secs=1 must time out stalling probe well before default 5s PROBE_TIMEOUT"
    );
}
