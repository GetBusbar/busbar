// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression tests for engine-native `failover.hedge` and provider `upstream_credentials: passthrough`.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use busbar_config::{Binding, Member};
use busbar_host::carriers::{bind, serve, Exchange as _, Request, Respond};
use busbar_host::egress::Accept;
use busbar_host::kinds::{Plane, Transport};
use busbar_host::{admit, Linked};
use busbar_plugin_sdk::records::{tag as g, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport as t;

use crate::{Chain, Node, Serving, Snapshot};

mod h1_wire_tx {
    use busbar_plugin_sdk::fail::{failed, refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer as _};
    use busbar_plugin_sdk::transport::{self as tp, tag, ConnInfo, StreamFlow};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;

    pub struct H1Wire;

    pub struct Session {
        server: bool,
        next_stream: u64,
        active: u64,
        buf: Vec<u8>,
        headed: bool,
        remaining: Option<usize>,
    }

    fn full<T>(_: T) -> Fail {
        Fail::failed(failed::F_LIMIT)
    }

    impl Open for H1Wire {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_OFFER)
                .facts(tp::FB_CLIENT | tp::FB_SERVER)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for H1Wire {
        type Session = Session;

        fn begin(
            &self,
            _h: &Host,
            conn: &ConnInfo<'_>,
            out: &mut Out<'_>,
        ) -> Result<Session, Fail> {
            out.put_pod(
                tag::SESSION,
                &tp::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )
            .map_err(full)?;
            Ok(Session {
                server: conn.role == tp::ROLE_SERVER,
                next_stream: 1,
                active: 0,
                buf: Vec::new(),
                headed: false,
                remaining: None,
            })
        }

        fn ingest(
            &self,
            _h: &Host,
            s: &mut Session,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let chunk = bytes.get();
            out.put_pod(
                tag::TAKEN,
                &U32Rec {
                    value: u32::try_from(chunk.len()).unwrap_or(u32::MAX),
                    _r: 0,
                },
            )
            .map_err(full)?;
            if chunk.is_empty() {
                if s.headed && !s.server && s.remaining.is_none() {
                    out.put_pod(tag::STREAM_END, &StreamFlow { stream: s.active })
                        .map_err(full)?;
                }
                return Ok(());
            }
            s.buf.extend_from_slice(chunk);
            if !s.headed {
                let Some(pos) = s.buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    return Ok(());
                };
                let head_str = String::from_utf8_lossy(&s.buf[..pos]).into_owned();
                let body_start = pos + 4;
                let mut lines = head_str.split("\r\n");
                let first_line = lines.next().unwrap_or("");
                let mut head = Reply::new();
                if s.server {
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("POST");
                    let path = parts.next().unwrap_or("/");
                    head.put_text(g::H_METHOD, method).map_err(full)?;
                    head.put_text(g::H_PATH, path).map_err(full)?;
                    let id = s.next_stream;
                    s.next_stream += 1;
                    s.active = id;
                } else {
                    let status: u32 = first_line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(502);
                    head.put_pod(
                        g::H_STATUS,
                        &U32Rec {
                            value: status,
                            _r: 0,
                        },
                    )
                    .map_err(full)?;
                }
                let mut cl: Option<usize> = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let name = k.trim();
                        let val = v.trim();
                        if name.eq_ignore_ascii_case("content-length") {
                            cl = val.parse().ok();
                        }
                        head.put_pair(g::PAIR, name, val.as_bytes()).map_err(full)?;
                    }
                }
                s.headed = true;
                s.remaining = cl;
                let rest = s.buf.split_off(body_start);
                s.buf = rest;
                out.put_pod_tail(
                    tag::STREAM_HEAD,
                    &tp::StreamHead {
                        stream: s.active,
                        flags: 0,
                        _r: 0,
                    },
                    head.as_bytes(),
                )
                .map_err(full)?;
            }
            if s.headed {
                match s.remaining {
                    Some(0) => {
                        out.put_pod(tag::STREAM_END, &StreamFlow { stream: s.active })
                            .map_err(full)?;
                        s.headed = false;
                        s.remaining = None;
                    }
                    Some(rem) => {
                        let take = rem.min(s.buf.len());
                        if take > 0 {
                            let body: Vec<u8> = s.buf.drain(..take).collect();
                            out.put_pod_tail(
                                tag::STREAM_BODY,
                                &tp::StreamBody {
                                    stream: s.active,
                                    flags: 0,
                                    _r: 0,
                                },
                                &body,
                            )
                            .map_err(full)?;
                        }
                        let left = rem - take;
                        s.remaining = Some(left);
                        if left == 0 {
                            out.put_pod(tag::STREAM_END, &StreamFlow { stream: s.active })
                                .map_err(full)?;
                            s.headed = false;
                            s.remaining = None;
                        }
                    }
                    None if !s.buf.is_empty() => {
                        let body = std::mem::take(&mut s.buf);
                        out.put_pod_tail(
                            tag::STREAM_BODY,
                            &tp::StreamBody {
                                stream: s.active,
                                flags: 0,
                                _r: 0,
                            },
                            &body,
                        )
                        .map_err(full)?;
                    }
                    None => {}
                }
            }
            Ok(())
        }

        fn emit(
            &self,
            _h: &Host,
            s: &mut Session,
            stream: u64,
            pieces: u32,
            _arg: u32,
            _credit: u64,
            parts: Slice<'_, Bytes<'_>>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if pieces & tp::E_RESET != 0 {
                out.put_pod(
                    tag::CLOSE,
                    &tp::CloseRec {
                        how: tp::CLOSE_ABORT,
                        _r: 0,
                    },
                )
                .map_err(full)?;
                return Ok(());
            }
            if s.server {
                let mut idx = 0usize;
                if pieces & tp::E_HEAD != 0 {
                    let mut status = 200u32;
                    if let Some(head_bytes) = parts.get().get(idx) {
                        for rec in Records::new(head_bytes.get()).flatten() {
                            if rec.tag == g::H_STATUS {
                                if let Ok(c) = rec.pod::<U32Rec>() {
                                    status = c.value;
                                }
                            }
                        }
                    }
                    idx += 1;
                    let body = if pieces & tp::E_BODY != 0 {
                        parts.get().get(idx).copied().map_or(&[][..], Bytes::get)
                    } else {
                        &[][..]
                    };
                    let head = format!(
                        "HTTP/1.1 {status} OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    out.put_pod_tail(
                        tag::WIRE_PART,
                        &tp::WirePart {
                            stream,
                            class: tp::WIRE_CONTROL,
                            _r: 0,
                        },
                        head.as_bytes(),
                    )
                    .map_err(full)?;
                    if !body.is_empty() {
                        out.put_pod_tail(
                            tag::WIRE_PART,
                            &tp::WirePart {
                                stream,
                                class: tp::WIRE_PAYLOAD,
                                _r: 0,
                            },
                            body,
                        )
                        .map_err(full)?;
                    }
                    if pieces & tp::E_END != 0 {
                        out.put_pod(
                            tag::WIRE_END,
                            &tp::WireEnd {
                                stream,
                                how: tp::END_FLUSH,
                                arg: 0,
                            },
                        )
                        .map_err(full)?;
                    }
                }
                return Ok(());
            }
            let (true, Some(head_bytes)) = (
                pieces & tp::E_HEAD != 0 && stream == 0,
                parts.get().first().copied(),
            ) else {
                return Ok(());
            };
            let (mut method, mut path, mut authority) = ("POST", "/", "");
            let mut extra_headers = String::new();
            for rec in Records::new(head_bytes.get()).flatten() {
                match rec.tag {
                    g::H_METHOD => method = rec.text().unwrap_or("POST"),
                    g::H_PATH => path = rec.text().unwrap_or("/"),
                    g::H_AUTHORITY => authority = rec.text().unwrap_or(""),
                    g::PAIR => {
                        if let Ok((name, val)) = rec.pair() {
                            if let Ok(v) = std::str::from_utf8(val) {
                                extra_headers.push_str(&format!("{name}: {v}\r\n"));
                            }
                        }
                    }
                    _ => {}
                }
            }
            let body = if pieces & tp::E_BODY != 0 {
                parts.get().get(1).copied().map_or(&[][..], Bytes::get)
            } else {
                &[][..]
            };
            let id = s.next_stream;
            s.next_stream += 1;
            s.active = id;
            s.buf.clear();
            s.headed = false;
            s.remaining = None;
            out.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: id })
                .map_err(full)?;
            let req_head = format!(
                "{method} {path} HTTP/1.1\r\nhost: {authority}\r\n{extra_headers}content-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            out.put_pod_tail(
                tag::WIRE_PART,
                &tp::WirePart {
                    stream: id,
                    class: tp::WIRE_CONTROL,
                    _r: 0,
                },
                req_head.as_bytes(),
            )
            .map_err(full)?;
            if !body.is_empty() {
                out.put_pod_tail(
                    tag::WIRE_PART,
                    &tp::WirePart {
                        stream: id,
                        class: tp::WIRE_PAYLOAD,
                        _r: 0,
                    },
                    body,
                )
                .map_err(full)?;
            }
            if pieces & tp::E_END != 0 {
                out.put_pod(
                    tag::WIRE_END,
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
                tp::ROLE_CLIENT | tp::ROLE_SERVER => {
                    out.put_text(tag::ALPN, "http/1.1").map_err(full)
                }
                _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
            }
        }
    }

    busbar_plugin_sdk::plugin!(Transport, H1Wire, name: "engine-fixture-h1-wire");
}

mod hedge_plane {
    use std::sync::atomic::{AtomicBool, Ordering};

    use busbar_plugin_sdk::codes::route::METHOD_POST;
    use busbar_plugin_sdk::fail::{refused::R_INVALID, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as t, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer as _};
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::vocab::route1::{self, Has};
    use busbar_plugin_sdk::Plane;

    pub const POOL_HEADER: &str = "x-test-pool";
    pub static PLANE_SAW_AUTHORIZATION: AtomicBool = AtomicBool::new(false);
    const ROUTE: u32 = 1;

    pub struct TestHedgePlane;

    #[derive(Default)]
    pub struct Sess {
        req_body: Vec<u8>,
        served: Option<u32>,
        resp_body: Vec<u8>,
        answered: bool,
    }

    impl Open for TestHedgePlane {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(p::REQUIRED)
                .schema(r#"{"type":"object"}"#)
                .item_text(t::D_ROOT_TERM, "pools")
                .item_text(t::D_PROVIDER_PROTOCOL, "openai")
                .item_text(t::D_HEAD_READ, "*");
            p::protocol_caller_carrier(d, "openai", "authorization", Some("Bearer"));
            let mut route = Reply::new();
            route1::write_route(
                &mut route,
                &p::RouteRec {
                    route: ROUTE,
                    methods: METHOD_POST,
                    flags: 0,
                    auth: 0,
                },
                "/v1/chat/completions",
                &p::RouteAdmissionRec {
                    route: ROUTE,
                    scope: p::SCOPE_WALK,
                    money: p::MONEY_NONE,
                    callers: p::CALLERS_SHARED,
                },
                "pools",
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

    fn respond(out: &mut Out<'_>, status: u32, body: &[u8]) -> Result<(), Fail> {
        out.put_pod(t::RESPOND, &p::Respond { status, flags: 0 })?;
        out.put_pair(g::PAIR, "content-type", b"application/json")?;
        if !body.is_empty() {
            out.put(t::BODY, body)?;
        }
        out.put(t::END, b"")?;
        Ok(())
    }

    impl Plane for TestHedgePlane {
        type Session = Sess;

        fn request(
            &self,
            _h: &Host,
            req: &PlaneReq<'_>,
            body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<Sess, Fail> {
            for pair in req.headers.get() {
                if pair.name.get().eq_ignore_ascii_case("authorization") {
                    PLANE_SAW_AUTHORIZATION.store(true, Ordering::Release);
                }
            }
            let pool = req
                .headers
                .get()
                .iter()
                .find(|pair| pair.name.get().eq_ignore_ascii_case(POOL_HEADER))
                .and_then(|pair| std::str::from_utf8(pair.value.get()).ok())
                .filter(|v| !v.is_empty())
                .unwrap_or("primary");
            out.put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })?;
            out.put_fact_text(p::W_MEMBER, pool)?;
            Ok(Sess {
                req_body: body.get().to_vec(),
                ..Sess::default()
            })
        }

        fn upstream(
            &self,
            _h: &Host,
            sess: &mut Sess,
            _target: &Target<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            sess.served = None;
            sess.resp_body.clear();
            out.put_text(g::H_METHOD, "POST")?;
            out.put_text(g::H_PATH, "/v1/chat/completions")?;
            out.put_pair(g::PAIR, "content-type", b"application/json")?;
            if !sess.req_body.is_empty() {
                out.put(t::UP_BODY, &sess.req_body)?;
            }
            Ok(())
        }

        fn piece(
            &self,
            _h: &Host,
            sess: &mut Sess,
            from: u32,
            exchange: u32,
            flags: u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if exchange != 0 || sess.answered {
                return Ok(());
            }
            match from {
                p::FROM_UPSTREAM => {
                    if flags & p::P_HEAD != 0 {
                        let status = Records::new(bytes.get())
                            .flatten()
                            .find(|r| r.tag == g::H_STATUS)
                            .and_then(|r| r.pod::<U32Rec>().ok())
                            .map(|s| s.value)
                            .ok_or_else(|| Fail::refused(R_INVALID))?;
                        sess.served = Some(status);
                    }
                    if flags & p::P_BODY != 0 {
                        sess.resp_body.extend_from_slice(bytes.get());
                    }
                    if flags & p::P_END != 0 {
                        if let Some(status) = sess.served {
                            sess.answered = true;
                            respond(out, status, &sess.resp_body)?;
                        }
                    }
                    Ok(())
                }
                p::FROM_CORE => {
                    if flags & p::P_EXHAUSTED != 0 {
                        let status = Records::new(bytes.get())
                            .flatten()
                            .find(|r| r.tag == t::REFUSAL)
                            .and_then(|r| r.pod_tail::<p::RefusalRec>().ok())
                            .map_or(503, |(r, _)| r.status);
                        sess.answered = true;
                        respond(out, status, b"exhausted")?;
                    }
                    Ok(())
                }
                _ => Ok(()),
            }
        }

        fn end(&self, _h: &Host, _sess: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, TestHedgePlane, name: "engine-fixture-hedge-plane");
}

#[derive(Default)]
struct Capture {
    status: u16,
    body: Vec<u8>,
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

fn read_http_request(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..head_end]);
    let cl: usize = head_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < head_end + cl {
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(buf)
}

fn wait_for_eof(stream: &mut TcpStream, stop: &AtomicBool) -> bool {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut buf = [0u8; 64];
    while !stop.load(Ordering::Acquire) {
        match stream.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => return true,
        }
    }
    false
}

struct UpstreamHarness {
    port: u16,
    accepted: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UpstreamHarness {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(usize, TcpStream, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>, Arc<AtomicBool>)
            + Send
            + Sync
            + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let accepted = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(handler);

        let (h_acc, h_closed, h_cap, h_stop) = (
            Arc::clone(&accepted),
            Arc::clone(&closed),
            Arc::clone(&captured),
            Arc::clone(&stop),
        );
        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !h_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let seq = h_acc.fetch_add(1, Ordering::AcqRel) + 1;
                        let f = Arc::clone(&handler);
                        let cl = Arc::clone(&h_closed);
                        let cap = Arc::clone(&h_cap);
                        let st = Arc::clone(&h_stop);
                        workers.push(thread::spawn(move || f(seq, stream, cl, cap, st)));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        Self {
            port,
            accepted,
            closed,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for UpstreamHarness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn open_h1_transport() -> Arc<Transport> {
    let image = admit(
        Linked {
            alias: "engine-fixture-h1-wire",
            plugin: &h1_wire_tx::PLUGIN,
        },
        20,
    )
    .expect("h1 wire admitted");
    Arc::new(Transport::open(&image, "listen").expect("h1 wire opens"))
}

fn hedge_plane_spec() -> busbar_config::Plane {
    busbar_config::Plane {
        term: "pools".to_owned(),
        protocols: vec!["openai".to_owned()],
        members: vec!["/models/*".to_owned()],
        groups: vec!["/*".to_owned()],
        catalog: true,
        legacy: true,
        ..busbar_config::Plane::default()
    }
}

fn build_node(cfg: &str, head_timeout: Duration, transport: Arc<Transport>) -> Node {
    let settled = busbar_config::load::read(cfg).expect("config settles");
    let plane_img = admit(
        Linked {
            alias: "engine-fixture-hedge-plane",
            plugin: &hedge_plane::PLUGIN,
        },
        21,
    )
    .expect("hedge plane admitted");
    let plane =
        Plane::open(&plane_img, "pools", b"{}", None, Accept::default()).expect("plane opens");
    let spec = hedge_plane_spec();
    let snapshot =
        Snapshot::compile(&settled, Some(&spec), plane.describe()).expect("snapshot compiles");
    let serving = Serving::new(snapshot, plane, transport);
    let (chain, _) = Chain::open(&[], &[Member::Anonymous], None, None, &|_| 0).expect("chain");
    let binding = Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![
            ("allowed_pools".to_owned(), vec!["*".to_owned()]),
            ("allow_caller_credential".to_owned(), vec!["*".to_owned()]),
        ],
        group: None,
        admin_scope: None,
    };
    Node::new(vec![serving])
        .authenticating(chain)
        .granting(&[binding])
        .upstream_timeout(head_timeout)
}

fn make_request(pool: &str, auth: Option<&str>, body: &[u8]) -> Request {
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "POST").expect("method");
    head.put_text(g::H_PATH, "/v1/chat/completions")
        .expect("path");
    head.put_pair(g::PAIR, hedge_plane::POOL_HEADER, pool.as_bytes())
        .expect("pool header");
    if let Some(auth_val) = auth {
        head.put_pair(g::PAIR, "authorization", auth_val.as_bytes())
            .expect("auth header");
    }
    Request {
        stream: 1,
        head: head.as_bytes().to_vec(),
        body: body.to_vec(),
        ..Request::default()
    }
}

#[test]
fn hedge_hanging_upstream_20_percent_hang_rate_answers_100_percent() {
    let up = UpstreamHarness::start(|seq, mut stream, closed, _cap, stop| {
        if read_http_request(&mut stream).is_none() {
            return;
        }
        // Every 5th connection (20% hang rate) hangs until closed.
        if seq % 5 == 0 {
            if wait_for_eof(&mut stream, &stop) {
                closed.fetch_add(1, Ordering::AcqRel);
            }
            return;
        }
        let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
        let _ = stream.write_all(resp);
        let _ = stream.flush();
    });
    let cfg = format!(
        "\
config_version: 1
providers:
  p1:
    protocol: openai
    base_url: \"http://127.0.0.1:{}\"
    api_key: none
    allow_private: true
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback hedge test\"
pools:
  models:
    m1:
      provider: p1
  primary:
    members: [m1]
    failover:
      max_hops: 3
      timeout_secs: 2
      hedge:
        after_ms: 40
        max_extra: 2
        retry_on_status: [503]
        max_body_bytes: 65536
",
        up.port
    );
    let node = build_node(&cfg, Duration::from_millis(600), open_h1_transport());
    let rt = busbar_host::rt::current_thread().expect("rt");
    rt.block_on(async {
        for i in 0..20 {
            let req = make_request("primary", None, b"{\"n\":1}");
            let mut out = Capture::default();
            node.serve(&req, &mut out).await;
            assert_eq!(
                out.status, 200,
                "request {i} must be answered 200 despite 20% upstream hang rate"
            );
            assert_eq!(out.body, b"ok");
        }
    });
}

#[test]
fn hedge_first_attempt_answers_at_9s_while_second_hangs() {
    let up = UpstreamHarness::start(|seq, mut stream, closed, _cap, stop| {
        if read_http_request(&mut stream).is_none() {
            return;
        }
        if seq == 1 {
            // First attempt answers after 9s while hedged attempt 2 hangs.
            let deadline = Instant::now() + Duration::from_secs(9);
            while Instant::now() < deadline && !stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(25));
            }
            let resp =
                b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nfirst-win";
            let _ = stream.write_all(resp);
            let _ = stream.flush();
        } else if wait_for_eof(&mut stream, &stop) {
            closed.fetch_add(1, Ordering::AcqRel);
        }
    });
    let cfg = format!(
        "\
config_version: 1
providers:
  p1:
    protocol: openai
    base_url: \"http://127.0.0.1:{}\"
    api_key: none
    allow_private: true
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback hedge test\"
pools:
  models:
    m1:
      provider: p1
  primary:
    members: [m1]
    failover:
      max_hops: 3
      timeout_secs: 15
      hedge:
        after_ms: 100
        max_extra: 1
",
        up.port
    );
    let node = build_node(&cfg, Duration::from_secs(15), open_h1_transport());
    let rt = busbar_host::rt::current_thread().expect("rt");
    rt.block_on(async {
        let req = make_request("primary", None, b"{\"slow\":true}");
        let mut out = Capture::default();
        node.serve(&req, &mut out).await;
        assert_eq!(out.status, 200);
        assert_eq!(out.body, b"first-win");
    });
    assert!(
        up.accepted.load(Ordering::Acquire) >= 2,
        "hedged second attempt must have been dispatched while attempt 1 stayed alive"
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while up.closed.load(Ordering::Acquire) < 1 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        up.closed.load(Ordering::Acquire) >= 1,
        "losing hedged attempt must be cancelled once attempt 1 wins"
    );
}

#[test]
fn hedge_client_disconnect_cancels_all_attempts() {
    let up = UpstreamHarness::start(|_seq, mut stream, closed, _cap, stop| {
        if read_http_request(&mut stream).is_none() {
            return;
        }
        if wait_for_eof(&mut stream, &stop) {
            closed.fetch_add(1, Ordering::AcqRel);
        }
    });
    let cfg = format!(
        "\
config_version: 1
providers:
  p1:
    protocol: openai
    base_url: \"http://127.0.0.1:{}\"
    api_key: none
    allow_private: true
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback hedge test\"
pools:
  models:
    m1:
      provider: p1
  primary:
    members: [m1]
    failover:
      max_hops: 3
      timeout_secs: 10
      hedge:
        after_ms: 40
        max_extra: 2
",
        up.port
    );
    let tx = open_h1_transport();
    let node = Arc::new(build_node(&cfg, Duration::from_secs(10), Arc::clone(&tx)));
    let listener = bind("127.0.0.1:0", tx, 1, None).expect("bind test listener");
    let listen_addr = listener.addr();
    let running = serve(vec![listener], node).expect("serve test listener");

    let mut client = TcpStream::connect(listen_addr).expect("connect to busbar");
    let raw_req = b"POST /v1/chat/completions HTTP/1.1\r\nhost: localhost\r\nx-test-pool: primary\r\ncontent-length: 2\r\n\r\n{}";
    client.write_all(raw_req).expect("send request");
    client.flush().expect("flush request");

    let wait_accept = Instant::now() + Duration::from_secs(2);
    while up.accepted.load(Ordering::Acquire) < 2 && Instant::now() < wait_accept {
        thread::sleep(Duration::from_millis(15));
    }
    let accepted = up.accepted.load(Ordering::Acquire);
    assert!(
        accepted >= 2,
        "expected original + hedged upstream attempt before client disconnect, got {accepted}"
    );

    // Client disconnects abruptly.
    drop(client);

    let wait_cancel = Instant::now() + Duration::from_secs(2);
    while up.closed.load(Ordering::Acquire) < accepted && Instant::now() < wait_cancel {
        thread::sleep(Duration::from_millis(20));
    }
    let closed = up.closed.load(Ordering::Acquire);
    assert!(
        closed >= accepted,
        "client disconnect must cancel all {accepted} in-flight upstream attempts (closed={closed})"
    );
    running.stop();
}

#[test]
fn route_without_hedge_sends_once() {
    let up = UpstreamHarness::start(|_seq, mut stream, _closed, _cap, _stop| {
        if read_http_request(&mut stream).is_none() {
            return;
        }
        thread::sleep(Duration::from_millis(120));
        let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\nonce";
        let _ = stream.write_all(resp);
        let _ = stream.flush();
    });
    let cfg = format!(
        "\
config_version: 1
providers:
  p1:
    protocol: openai
    base_url: \"http://127.0.0.1:{}\"
    api_key: none
    allow_private: true
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback no-hedge test\"
pools:
  models:
    m1:
      provider: p1
  primary:
    members: [m1]
    failover:
      max_hops: 1
      timeout_secs: 2
",
        up.port
    );
    let node = build_node(&cfg, Duration::from_secs(2), open_h1_transport());
    let rt = busbar_host::rt::current_thread().expect("rt");
    rt.block_on(async {
        let req = make_request("primary", None, b"{}");
        let mut out = Capture::default();
        node.serve(&req, &mut out).await;
        assert_eq!(out.status, 200);
        assert_eq!(out.body, b"once");
    });
    assert_eq!(
        up.accepted.load(Ordering::Acquire),
        1,
        "route without hedge must send exactly once"
    );
}
#[test]
fn hedge_retry_on_status_503_triggers_immediate_hedge_and_serves_200() {
    let up = UpstreamHarness::start(|seq, mut stream, _closed, _cap, _stop| {
        if read_http_request(&mut stream).is_none() {
            return;
        }
        let resp = if seq == 1 {
            b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\nconnection: close\r\n\r\nbusy".as_slice()
        } else {
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".as_slice()
        };
        let _ = stream.write_all(resp);
        let _ = stream.flush();
    });
    let cfg = format!(
        "\
config_version: 1
providers:
  p1:
    protocol: openai
    base_url: \"http://127.0.0.1:{}\"
    api_key: none
    allow_private: true
    insecure_transport:
      accept: [plaintext]
      reason: \"retry_on_status 503 test\"
pools:
  models:
    m1:
      provider: p1
  primary:
    members: [m1]
    failover:
      max_hops: 1
      timeout_secs: 5
      hedge:
        after_ms: 5000
        max_extra: 1
        retry_on_status: [503]
",
        up.port
    );
    let node = build_node(&cfg, Duration::from_secs(5), open_h1_transport());
    let rt = busbar_host::rt::current_thread().expect("rt");
    rt.block_on(async {
        let req = make_request("primary", None, b"{}");
        let mut out = Capture::default();
        node.serve(&req, &mut out).await;
        assert_eq!(out.status, 200);
        assert_eq!(out.body, b"ok");
    });
    assert_eq!(
        up.accepted.load(Ordering::Acquire),
        2,
        "503 under retry_on_status must immediately dispatch hedged retry"
    );
}

#[test]
fn hedge_retry_on_status_503_when_all_legs_return_503() {
    let up = UpstreamHarness::start(|_seq, mut stream, _closed, _cap, _stop| {
        if read_http_request(&mut stream).is_none() {
            return;
        }
        let resp =
            b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\nconnection: close\r\n\r\nbusy";
        let _ = stream.write_all(resp);
        let _ = stream.flush();
    });
    let cfg = format!(
        "\
config_version: 1
providers:
  p1:
    protocol: openai
    base_url: \"http://127.0.0.1:{}\"
    api_key: none
    allow_private: true
    insecure_transport:
      accept: [plaintext]
      reason: \"all legs 503 test\"
pools:
  models:
    m1:
      provider: p1
  primary:
    members: [m1]
    failover:
      max_hops: 1
      timeout_secs: 5
      hedge:
        after_ms: 5000
        max_extra: 2
        retry_on_status: [503]
",
        up.port
    );
    let node = build_node(&cfg, Duration::from_secs(5), open_h1_transport());
    let rt = busbar_host::rt::current_thread().expect("rt");
    rt.block_on(async {
        let req = make_request("primary", None, b"{}");
        let mut out = Capture::default();
        node.serve(&req, &mut out).await;
        assert_eq!(out.status, 503);
    });
    assert_eq!(
        up.accepted.load(Ordering::Acquire),
        3,
        "all 1 + max_extra legs should be tried before returning 503"
    );
}

#[test]
fn attempt_timeout_ms_bounds_a_hedged_attempt_and_fails_over() {
    let hung = UpstreamHarness::start(|_seq, mut stream, closed, _cap, stop| {
        if read_http_request(&mut stream).is_some() && wait_for_eof(&mut stream, &stop) {
            closed.fetch_add(1, Ordering::AcqRel);
        }
    });
    let good = UpstreamHarness::start(|_seq, mut stream, _closed, _cap, _stop| {
        if read_http_request(&mut stream).is_none() {
            return;
        }
        let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
        let _ = stream.write_all(resp);
        let _ = stream.flush();
    });
    let provider = |name: &str, port: u16| {
        format!(
            "  {name}:\n    protocol: openai\n    base_url: \"http://127.0.0.1:{port}\"\n    api_key: none\n    \
             allow_private: true\n    insecure_transport:\n      accept: [plaintext]\n      reason: \"loopback hedge test\"\n"
        )
    };
    let cfg = format!(
        "config_version: 1\nproviders:\n{}{}\
pools:
  models:
    m1:
      provider: hung
      attempt_timeout_ms: 300
    m2:
      provider: good
  primary:
    members: [m1, m2]
    failover:
      max_hops: 3
      timeout_secs: 10
      hedge:
        after_ms: 40
        max_extra: 1
",
        provider("hung", hung.port),
        provider("good", good.port)
    );
    let node = build_node(&cfg, Duration::from_secs(10), open_h1_transport());
    let rt = busbar_host::rt::current_thread().expect("rt");
    rt.block_on(async {
        let started = Instant::now();
        let mut out = Capture::default();
        node.serve(&make_request("primary", None, b"{}"), &mut out)
            .await;
        assert_eq!(out.status, 200, "the walk moves on to the next member");
        assert_eq!(out.body, b"ok");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "attempt_timeout_ms must bound a hedged attempt, not the 10 s head timeout"
        );
    });
    assert_eq!(
        hung.accepted.load(Ordering::Acquire),
        2,
        "the hung member is hedged once before its attempt expires"
    );
}
