// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Safe failover regression tests for GitHub #1875 (RFC 9110 §9.2.2):
//! - Indeterminate post-write transport failures (EOF, TCP reset, head timeout - on fresh or
//!   reused keep-alive connections) MUST NOT silently fail over to another member or fallback pool.
//! - Pre-write connect failures and explicit provider refusals (`429`, `529`, `503`) MUST fail
//!   over cleanly on both LLM pools and non-legacy section pools.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use busbar_config::{Binding, Member, Plane as PlaneSpec};
use busbar_host::carriers::{Exchange as _, Request, Respond};
use busbar_host::kinds::{Plane, Transport};
use busbar_host::{admit, Linked};
use busbar_plugin_sdk::host_side::Accept;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport as t;

use crate::{Chain, Node, Serving, Snapshot};

mod http1_tx {
    use std::sync::atomic::{AtomicBool, Ordering};

    use busbar_plugin_sdk::fail::{failed, refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer as _};
    use busbar_plugin_sdk::transport::{self as tp, tag, ConnInfo, StreamFlow};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;

    pub static CONTROL_FAIL_FIRST: AtomicBool = AtomicBool::new(false);

    pub struct Http1;

    pub struct Session {
        next_stream: u64,
        active: u64,
        buf: Vec<u8>,
        headed: bool,
        ended: bool,
        close_after_end: bool,
        remaining: Option<usize>,
        pending_wire: Option<(Vec<u8>, Vec<u8>, bool)>,
        abort_on_timer: bool,
    }

    pub struct DeferredHttp1;
    pub struct ControlOnlyHttp1;
    pub struct FailReuseHttp1;

    fn full<T>(_: T) -> Fail {
        Fail::failed(failed::F_LIMIT)
    }

    impl Open for Http1 {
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

    struct ParsedHead {
        status: u32,
        headers: Vec<(String, Vec<u8>)>,
        content_length: Option<usize>,
        close: bool,
    }

    fn parse_response_head(raw: &[u8]) -> Option<ParsedHead> {
        let text = std::str::from_utf8(raw).ok()?;
        let mut lines = text.split("\r\n");
        let status_line = lines.next()?;
        let status: u32 = status_line.split_whitespace().nth(1)?.parse().ok()?;
        let mut headers = Vec::new();
        let mut content_length = None;
        let mut close = false;
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                let lower = name.trim().to_ascii_lowercase();
                let trimmed = val.trim();
                if lower == "content-length" {
                    content_length = trimmed.parse::<usize>().ok();
                } else if lower == "connection"
                    && trimmed
                        .split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
                {
                    close = true;
                }
                headers.push((lower, trimmed.as_bytes().to_vec()));
            }
        }
        Some(ParsedHead {
            status,
            headers,
            content_length,
            close,
        })
    }

    impl Transport for Http1 {
        type Session = Session;

        fn begin(
            &self,
            _h: &Host,
            conn: &ConnInfo<'_>,
            out: &mut Out<'_>,
        ) -> Result<Session, Fail> {
            if conn.role != tp::ROLE_CLIENT {
                return Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    "fixture: client connections only",
                ));
            }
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
                next_stream: 1,
                active: 0,
                buf: Vec::new(),
                headed: false,
                ended: false,
                close_after_end: false,
                remaining: None,
                pending_wire: None,
                abort_on_timer: false,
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
            let taken = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            out.put_pod(
                tag::TAKEN,
                &U32Rec {
                    value: taken,
                    _r: 0,
                },
            )
            .map_err(full)?;
            if chunk.is_empty() {
                if s.headed && !s.ended && s.remaining.is_none() {
                    s.ended = true;
                    out.put_pod(tag::STREAM_END, &StreamFlow { stream: s.active })
                        .map_err(full)?;
                    out.put_pod(
                        tag::CLOSE,
                        &tp::CloseRec {
                            how: tp::CLOSE_GRACEFUL,
                            _r: 0,
                        },
                    )
                    .map_err(full)?;
                }
                return Ok(());
            }
            s.buf.extend_from_slice(chunk);
            if !s.headed {
                if let Some(pos) = s.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let parsed = parse_response_head(&s.buf[..pos]).ok_or_else(|| {
                        Fail::refused_because(refused::R_INVALID, "malformed HTTP/1.1 head")
                    })?;
                    s.buf.drain(..pos + 4);
                    s.headed = true;
                    s.close_after_end = parsed.close;
                    s.remaining = parsed.content_length;
                    let mut head = Reply::new();
                    head.put_pod(
                        g::H_STATUS,
                        &U32Rec {
                            value: parsed.status,
                            _r: 0,
                        },
                    )
                    .map_err(full)?;
                    for (name, value) in &parsed.headers {
                        head.put_pair(g::PAIR, name, value).map_err(full)?;
                    }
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
            }
            if s.headed && !s.ended {
                match s.remaining {
                    Some(rem) => {
                        let take = s.buf.len().min(rem);
                        if take > 0 {
                            out.put_pod_tail(
                                tag::STREAM_BODY,
                                &tp::StreamBody {
                                    stream: s.active,
                                    flags: 0,
                                    _r: 0,
                                },
                                &s.buf[..take],
                            )
                            .map_err(full)?;
                            s.buf.drain(..take);
                        }
                        let left = rem - take;
                        s.remaining = Some(left);
                        if left == 0 {
                            s.ended = true;
                            out.put_pod(tag::STREAM_END, &StreamFlow { stream: s.active })
                                .map_err(full)?;
                            if s.close_after_end {
                                out.put_pod(
                                    tag::CLOSE,
                                    &tp::CloseRec {
                                        how: tp::CLOSE_GRACEFUL,
                                        _r: 0,
                                    },
                                )
                                .map_err(full)?;
                            }
                        }
                    }
                    None if !s.buf.is_empty() => {
                        out.put_pod_tail(
                            tag::STREAM_BODY,
                            &tp::StreamBody {
                                stream: s.active,
                                flags: 0,
                                _r: 0,
                            },
                            &s.buf,
                        )
                        .map_err(full)?;
                        s.buf.clear();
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
            emit_inner(s, stream, pieces, parts, out, false)
        }

        fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            match role {
                tp::ROLE_CLIENT => out.put_text(tag::ALPN, "http/1.1").map_err(full),
                tp::ROLE_SERVER => Ok(()),
                _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
            }
        }
    }

    fn emit_inner(
        s: &mut Session,
        stream: u64,
        pieces: u32,
        parts: Slice<'_, Bytes<'_>>,
        out: &mut Out<'_>,
        defer: bool,
    ) -> Result<(), Fail> {
        let (true, Some(head_bytes)) = (
            pieces & tp::E_HEAD != 0 && stream == 0,
            parts.get().first().copied(),
        ) else {
            return Ok(());
        };
        let (mut method, mut path, mut authority) = ("POST", "/", "");
        for rec in Records::new(head_bytes.get()).flatten() {
            match rec.tag {
                g::H_METHOD => method = rec.text().unwrap_or("POST"),
                g::H_PATH => path = rec.text().unwrap_or("/"),
                g::H_AUTHORITY => authority = rec.text().unwrap_or(""),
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
        s.ended = false;
        s.close_after_end = false;
        s.remaining = None;
        s.pending_wire = None;
        out.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: id })
            .map_err(full)?;
        // Every credential line it was handed, so a test can count them on the wire.
        let credentials: String = Records::new(head_bytes.get())
            .flatten()
            .filter(|rec| rec.tag == g::PAIR)
            .filter_map(|rec| rec.pair().ok())
            .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(name, value)| format!("{name}: {}\r\n", String::from_utf8_lossy(value)))
            .collect();
        let req_head = format!(
            "{method} {path} HTTP/1.1\r\nhost: {authority}\r\ncontent-length: {}\r\n{credentials}connection: keep-alive\r\n\r\n",
            body.len()
        );
        let end = pieces & tp::E_END != 0;
        if defer {
            s.pending_wire = Some((req_head.into_bytes(), body.to_vec(), end));
            out.put_pod(tag::WAKE_AT, &tp::WakeAt { mono_ns: 1 })
                .map_err(full)?;
            return Ok(());
        }
        write_wire(out, id, req_head.as_bytes(), body, end)
    }

    fn write_wire(
        out: &mut Out<'_>,
        stream: u64,
        head: &[u8],
        body: &[u8],
        end: bool,
    ) -> Result<(), Fail> {
        out.put_pod_tail(
            tag::WIRE_PART,
            &tp::WirePart {
                stream,
                class: tp::WIRE_CONTROL,
                _r: 0,
            },
            head,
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
        if end {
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
        Ok(())
    }

    impl Open for DeferredHttp1 {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_TIMER | tp::M_OFFER)
                .facts(tp::FB_CLIENT)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for DeferredHttp1 {
        type Session = Session;

        fn begin(&self, h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail> {
            Http1.begin(h, conn, out)
        }

        fn ingest(
            &self,
            h: &Host,
            s: &mut Session,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Http1.ingest(h, s, bytes, out)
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
            emit_inner(s, stream, pieces, parts, out, true)
        }

        fn timer(&self, _h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
            out.put_pod(tag::TAKEN, &U32Rec { value: 0, _r: 0 })
                .map_err(full)?;
            if let Some((head, body, end)) = s.pending_wire.take() {
                write_wire(out, s.active, &head, &body, end)?;
            }
            Ok(())
        }

        fn offer(&self, h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            Http1.offer(h, role, out)
        }
    }

    impl Open for ControlOnlyHttp1 {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_TIMER | tp::M_OFFER)
                .facts(tp::FB_CLIENT)
                .schema(r#"{"type":"object"}"#);
        }
    }

    impl Transport for ControlOnlyHttp1 {
        type Session = Session;

        fn begin(&self, h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail> {
            Http1.begin(h, conn, out)
        }

        fn ingest(
            &self,
            h: &Host,
            s: &mut Session,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Http1.ingest(h, s, bytes, out)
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
            if pieces & tp::E_HEAD != 0
                && stream == 0
                && CONTROL_FAIL_FIRST.swap(false, Ordering::AcqRel)
            {
                let id = s.next_stream;
                s.next_stream += 1;
                s.active = id;
                s.abort_on_timer = true;
                out.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: id })
                    .map_err(full)?;
                out.put_pod_tail(
                    tag::WIRE_PART,
                    &tp::WirePart {
                        stream: 0,
                        class: tp::WIRE_CONTROL,
                        _r: 0,
                    },
                    b"PING\r\n",
                )
                .map_err(full)?;
                out.put_pod(tag::WAKE_AT, &tp::WakeAt { mono_ns: 1 })
                    .map_err(full)?;
                return Ok(());
            }
            emit_inner(s, stream, pieces, parts, out, false)
        }

        fn timer(&self, _h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
            out.put_pod(tag::TAKEN, &U32Rec { value: 0, _r: 0 })
                .map_err(full)?;
            if s.abort_on_timer {
                s.abort_on_timer = false;
                out.put_pod(
                    tag::CLOSE,
                    &tp::CloseRec {
                        how: tp::CLOSE_ABORT,
                        _r: 0,
                    },
                )
                .map_err(full)?;
            }
            Ok(())
        }

        fn offer(&self, h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            Http1.offer(h, role, out)
        }
    }

    impl Open for FailReuseHttp1 {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            Http1::describe(d);
        }
    }

    impl Transport for FailReuseHttp1 {
        type Session = Session;

        fn begin(&self, h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail> {
            Http1.begin(h, conn, out)
        }

        fn ingest(
            &self,
            h: &Host,
            s: &mut Session,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Http1.ingest(h, s, bytes, out)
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
            if pieces & tp::E_HEAD != 0 && stream == 0 && s.next_stream > 1 {
                return Err(Fail::failed(failed::F_UNAVAILABLE));
            }
            emit_inner(s, stream, pieces, parts, out, false)
        }

        fn offer(&self, h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            Http1.offer(h, role, out)
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Http1, name: "engine-fixture-http1");
}

mod deferred_http1_tx {
    use super::http1_tx::DeferredHttp1;

    busbar_plugin_sdk::plugin!(Transport, DeferredHttp1, name: "engine-fixture-http1-deferred");
}

mod control_only_http1_tx {
    use super::http1_tx::ControlOnlyHttp1;

    busbar_plugin_sdk::plugin!(
        Transport,
        ControlOnlyHttp1,
        name: "engine-fixture-http1-control-only"
    );
}

mod fail_reuse_http1_tx {
    use super::http1_tx::FailReuseHttp1;

    busbar_plugin_sdk::plugin!(
        Transport,
        FailReuseHttp1,
        name: "engine-fixture-http1-fail-reuse"
    );
}

mod llm_plane {
    use std::sync::atomic::{AtomicU32, Ordering};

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
    const ROUTE: u32 = 1;
    pub static LAST_PROBE_STATUS: AtomicU32 = AtomicU32::new(0);

    pub struct TestLlm;

    #[derive(Default)]
    pub struct Sess {
        req_body: Vec<u8>,
        served: Option<u32>,
        resp_body: Vec<u8>,
        answered: bool,
        open_followup: bool,
        is_probe: bool,
        probe_status: Option<u32>,
    }

    impl Open for TestLlm {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(p::REQUIRED | p::M_PROBE)
                .facts(p::FB_PROBES)
                .schema(r#"{"type":"object"}"#)
                .item_text(t::D_ROOT_TERM, "pools")
                .item_text(t::D_PROVIDER_PROTOCOL, "anthropic")
                .item_text(t::D_HEAD_READ, POOL_HEADER);
            p::protocol_caller_carrier(d, "anthropic", "x-upstream-key", None);
            let mut route = Reply::new();
            route1::write_route(
                &mut route,
                &p::RouteRec {
                    route: ROUTE,
                    methods: METHOD_POST,
                    flags: 0,
                    auth: 0,
                },
                "/v1/messages",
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
        out.put_pair(g::PAIR, "content-type", b"text/plain")?;
        if !body.is_empty() {
            out.put(t::BODY, body)?;
        }
        out.put(t::END, b"")?;
        Ok(())
    }

    fn refusal_status(bytes: &[u8]) -> Option<u32> {
        let rec = Records::new(bytes).next()?.ok()?;
        if rec.tag != t::REFUSAL {
            return None;
        }
        rec.pod_tail::<p::RefusalRec>()
            .ok()
            .map(|(refusal, _)| refusal.status)
    }

    impl Plane for TestLlm {
        type Session = Sess;

        fn request(
            &self,
            _h: &Host,
            req: &PlaneReq<'_>,
            body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<Sess, Fail> {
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
            sess.open_followup = false;
            out.put_pod(
                t::UP_CARRIER,
                &p::UpCarrier {
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_DEFAULT,
                },
            )?;
            out.put_text(g::H_METHOD, "POST")?;
            out.put_text(g::H_PATH, "/v1/messages")?;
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
            if sess.answered {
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
                        if sess.is_probe {
                            sess.probe_status = Some(status);
                            LAST_PROBE_STATUS.store(status, Ordering::Release);
                            return Ok(());
                        }
                        if matches!(status, 429 | 503 | 529) {
                            let class = if status == 429 {
                                p::FC_RATE_LIMIT
                            } else {
                                p::FC_OVERLOADED
                            };
                            out.put_pod(
                                t::ATTEMPT,
                                &p::AttemptRec {
                                    verdict: p::ATT_RETRY,
                                    class,
                                    retry_after_s: 0,
                                },
                            )?;
                            return Ok(());
                        }
                        if matches!(status, 401 | 402) {
                            let class = if status == 401 {
                                p::FC_AUTH
                            } else {
                                p::FC_MEMBER_DOWN
                            };
                            out.put_pod(
                                t::ATTEMPT,
                                &p::AttemptRec {
                                    verdict: p::ATT_HARD,
                                    class,
                                    retry_after_s: 0,
                                },
                            )?;
                            return Ok(());
                        }
                        if status == 500 {
                            let mode = Records::new(bytes.get()).flatten().find_map(|r| {
                                let (k, v) = (r.tag == g::PAIR).then(|| r.pair().ok())??;
                                k.eq_ignore_ascii_case("x-test-500-class")
                                    .then(|| std::str::from_utf8(v).ok())
                                    .flatten()
                            });
                            let (verdict, class) = match mode {
                                Some("context_length") => (p::ATT_RETRY, p::FC_CONTEXT_LENGTH),
                                Some("hard_context_length") => (p::ATT_HARD, p::FC_CONTEXT_LENGTH),
                                Some("retry_elsewhere") => (p::ATT_RETRY, p::FC_RETRY_ELSEWHERE),
                                _ => (p::ATT_RETRY, p::FC_SERVER),
                            };
                            out.put_pod(
                                t::ATTEMPT,
                                &p::AttemptRec {
                                    verdict,
                                    class,
                                    retry_after_s: 0,
                                },
                            )?;
                            return Ok(());
                        }
                        if status == 400 {
                            let mode = Records::new(bytes.get()).flatten().find_map(|r| {
                                let (k, v) = (r.tag == g::PAIR).then(|| r.pair().ok())??;
                                k.eq_ignore_ascii_case("x-test-400-class")
                                    .then(|| std::str::from_utf8(v).ok())
                                    .flatten()
                            });
                            let retry = p::AttemptRec {
                                verdict: p::ATT_RETRY,
                                class: p::FC_CONTEXT_LENGTH,
                                retry_after_s: 0,
                            };
                            let ok = p::AttemptRec {
                                verdict: p::ATT_OK,
                                class: p::FC_NONE,
                                retry_after_s: 0,
                            };
                            let relay = p::AttemptRec {
                                verdict: p::ATT_RELAY,
                                class: p::FC_NONE,
                                retry_after_s: 0,
                            };
                            match mode {
                                Some("conflict") => {
                                    out.put_pod(t::ATTEMPT, &retry)?;
                                    out.put_pod(
                                        t::ATTEMPT,
                                        &p::AttemptRec {
                                            verdict: p::ATT_RETRY,
                                            class: p::FC_SERVER,
                                            retry_after_s: 0,
                                        },
                                    )?;
                                }
                                Some("ok_then_retry") => {
                                    out.put_pod(t::ATTEMPT, &ok)?;
                                    out.put_pod(t::ATTEMPT, &retry)?;
                                }
                                Some("retry_then_ok") => {
                                    out.put_pod(t::ATTEMPT, &retry)?;
                                    out.put_pod(t::ATTEMPT, &ok)?;
                                }
                                Some("relay_then_retry") => {
                                    out.put_pod(t::ATTEMPT, &relay)?;
                                    out.put_pod(t::ATTEMPT, &retry)?;
                                }
                                Some("retry_then_relay") => {
                                    out.put_pod(t::ATTEMPT, &retry)?;
                                    out.put_pod(t::ATTEMPT, &relay)?;
                                }
                                _ => {
                                    out.put_pod(t::ATTEMPT, &retry)?;
                                }
                            }
                            return Ok(());
                        }
                        if exchange == 0
                            && Records::new(bytes.get()).flatten().any(|r| {
                                r.tag == g::PAIR
                                    && r.pair().ok().is_some_and(|(k, _)| {
                                        k.eq_ignore_ascii_case("x-test-open-followup")
                                    })
                            })
                        {
                            sess.open_followup = true;
                        }
                        sess.served = Some(status);
                    }
                    if flags & p::P_BODY != 0 {
                        sess.resp_body.extend_from_slice(bytes.get());
                    }
                    if flags & p::P_END != 0 {
                        if exchange == 0 && sess.open_followup {
                            sess.open_followup = false;
                            sess.served = None;
                            sess.resp_body.clear();
                            out.put_pod(
                                t::UP_NEW,
                                &p::UpNew {
                                    exchange: 1,
                                    carrier: p::CARRIER_DEFAULT,
                                    outbound: p::OUTBOUND_NONE,
                                    _r: 0,
                                },
                            )?;
                            out.put_text(g::H_METHOD, "POST")?;
                            out.put_text(g::H_PATH, "/v1/followup")?;
                            out.put(t::UP_BODY, b"{}")?;
                            return Ok(());
                        }
                        if let Some(status) = sess.served {
                            sess.answered = true;
                            respond(out, status, &sess.resp_body)?;
                        }
                    }
                    Ok(())
                }
                p::FROM_CORE => {
                    if let Some(status) = refusal_status(bytes.get()) {
                        sess.answered = true;
                        respond(out, status, b"")?;
                    } else if flags & p::P_EXHAUSTED != 0 {
                        sess.answered = true;
                        respond(out, 503, b"")?;
                    }
                    Ok(())
                }
                _ => Ok(()),
            }
        }

        fn end(&self, _h: &Host, s: Sess, out: &mut Out<'_>) -> Result<(), Fail> {
            if s.is_probe {
                let ok = u64::from(matches!(s.probe_status, Some(429 | 503 | 529)));
                out.put_fact(p::F_PROBE_OK, ok)?;
            }
            Ok(())
        }

        fn probe(&self, _h: &Host, _target: &Target<'_>, out: &mut Out<'_>) -> Result<Sess, Fail> {
            out.put_pod(
                t::UP_CARRIER,
                &p::UpCarrier {
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_NONE,
                },
            )?;
            out.put_text(g::H_METHOD, "GET")?;
            out.put_text(g::H_PATH, "/health")?;
            Ok(Sess {
                is_probe: true,
                ..Sess::default()
            })
        }
    }

    busbar_plugin_sdk::plugin!(Plane, TestLlm, name: "engine-fixture-llm");
}

mod section_plane {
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
    const ROUTE: u32 = 1;

    pub struct TestSection;

    #[derive(Default)]
    pub struct Sess {
        req_body: Vec<u8>,
        served: Option<u32>,
        resp_body: Vec<u8>,
        answered: bool,
    }

    impl Open for TestSection {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#)
                .item_text(t::D_ROOT_TERM, "tools")
                .item_text(t::D_UPSTREAM_PATH, "/servers/*")
                .item_text(t::D_GROUP_PATH, "/pools/*")
                .item_text(t::D_HEAD_READ, POOL_HEADER);
            let mut route = Reply::new();
            route1::write_route(
                &mut route,
                &p::RouteRec {
                    route: ROUTE,
                    methods: METHOD_POST,
                    flags: 0,
                    auth: 0,
                },
                "/v1/call",
                &p::RouteAdmissionRec {
                    route: ROUTE,
                    scope: p::SCOPE_WALK,
                    money: p::MONEY_NONE,
                    callers: p::CALLERS_SHARED,
                },
                "tools",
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
        out.put_pair(g::PAIR, "content-type", b"text/plain")?;
        if !body.is_empty() {
            out.put(t::BODY, body)?;
        }
        out.put(t::END, b"")?;
        Ok(())
    }

    fn refusal_status(bytes: &[u8]) -> Option<u32> {
        let rec = Records::new(bytes).next()?.ok()?;
        if rec.tag != t::REFUSAL {
            return None;
        }
        rec.pod_tail::<p::RefusalRec>()
            .ok()
            .map(|(refusal, _)| refusal.status)
    }

    impl Plane for TestSection {
        type Session = Sess;

        fn request(
            &self,
            _h: &Host,
            req: &PlaneReq<'_>,
            body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<Sess, Fail> {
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
            out.put_pod(
                t::UP_CARRIER,
                &p::UpCarrier {
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_NONE,
                },
            )?;
            out.put_text(g::H_METHOD, "POST")?;
            out.put_text(g::H_PATH, "/v1/call")?;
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
                        if matches!(status, 429 | 503 | 529) {
                            let class = if status == 429 {
                                p::FC_RATE_LIMIT
                            } else {
                                p::FC_OVERLOADED
                            };
                            out.put_pod(
                                t::ATTEMPT,
                                &p::AttemptRec {
                                    verdict: p::ATT_RETRY,
                                    class,
                                    retry_after_s: 0,
                                },
                            )?;
                            return Ok(());
                        }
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
                    if let Some(status) = refusal_status(bytes.get()) {
                        sess.answered = true;
                        respond(out, status, b"")?;
                    } else if flags & p::P_EXHAUSTED != 0 {
                        sess.answered = true;
                        respond(out, 503, b"")?;
                    }
                    Ok(())
                }
                _ => Ok(()),
            }
        }

        fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn probe(&self, _h: &Host, _target: &Target<'_>, out: &mut Out<'_>) -> Result<Sess, Fail> {
            out.put_pod(
                t::UP_CARRIER,
                &p::UpCarrier {
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_NONE,
                },
            )?;
            out.put_text(g::H_METHOD, "GET")?;
            out.put_text(g::H_PATH, "/health")?;
            Ok(Sess::default())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, TestSection, name: "engine-fixture-section");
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

#[derive(Clone)]
enum Action {
    /// Read the complete HTTP/1.1 request (headers + body), then close without answering.
    ReadAndEof,
    /// Read HTTP/1.1 headers and one body byte, then drop immediately with unread bytes in buffer.
    PartialReadReset,
    /// Read the complete HTTP/1.1 request, then hold the socket open until test teardown.
    ReadAndHang,
    /// Read the complete HTTP/1.1 request, then write a full HTTP/1.1 response.
    Respond {
        status: u16,
        retry_after: Option<u32>,
        body: Vec<u8>,
        keep_alive: bool,
    },
    /// Read the complete HTTP/1.1 request, then write a response with one custom header.
    RespondWith {
        status: u16,
        header: (&'static str, &'static str),
        body: Vec<u8>,
    },
    /// Read the complete HTTP/1.1 request, flush headers immediately, sleep `delay`, then write body.
    RespondDelayedBody {
        status: u16,
        retry_after: Option<u32>,
        delay: Duration,
        body: Vec<u8>,
    },
}

struct MockServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    conns: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockServer {
    fn start(actions: Vec<Action>, default_action: Action) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
        let port = listener.local_addr().expect("mock local addr").port();
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock listener");
        let hits = Arc::new(AtomicUsize::new(0));
        let conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let queue = Arc::new(Mutex::new(VecDeque::from(actions)));

        let h_hits = Arc::clone(&hits);
        let h_conns = Arc::clone(&conns);
        let h_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !h_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        h_conns.fetch_add(1, Ordering::AcqRel);
                        let w_hits = Arc::clone(&h_hits);
                        let w_stop = Arc::clone(&h_stop);
                        let w_queue = Arc::clone(&queue);
                        let w_default = default_action.clone();
                        workers.push(thread::spawn(move || {
                            handle_conn(stream, &w_hits, &w_stop, &w_queue, &w_default);
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Self {
            port,
            hits,
            conns,
            stop,
            handle: Some(handle),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Acquire)
    }

    fn conns(&self) -> usize {
        self.conns.load(Ordering::Acquire)
    }

    fn wait_conns(&self, expected: usize) {
        for _ in 0..500 {
            if self.conns() >= expected {
                return;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_request_headers(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<usize> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some(pos);
        }
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return None;
            }
            Err(_) => return None,
        }
    }
}

fn content_length_of(head: &[u8]) -> usize {
    std::str::from_utf8(head)
        .ok()
        .and_then(|text| {
            text.split("\r\n").find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| val.trim().parse::<usize>().ok())
                    .flatten()
            })
        })
        .unwrap_or(0)
}

fn read_exact_more(stream: &mut TcpStream, buf: &mut Vec<u8>, need: usize) -> bool {
    let mut tmp = [0u8; 4096];
    while buf.len() < need {
        match stream.read(&mut tmp) {
            Ok(0) => return false,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return false,
        }
    }
    buf.drain(..need);
    true
}

fn handle_conn(
    mut stream: TcpStream,
    hits: &AtomicUsize,
    stop: &AtomicBool,
    queue: &Mutex<VecDeque<Action>>,
    default_action: &Action,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    loop {
        let Some(head_end) = read_request_headers(&mut stream, &mut buf) else {
            return;
        };
        let body_len = content_length_of(&buf[..head_end]);
        buf.drain(..head_end + 4);
        let action = queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
            .unwrap_or_else(|| default_action.clone());
        match action {
            Action::PartialReadReset => {
                if body_len > 0 && buf.is_empty() {
                    let mut one = [0u8; 1];
                    let _ = stream.read(&mut one);
                }
                hits.fetch_add(1, Ordering::AcqRel);
                return;
            }
            Action::ReadAndEof => {
                if !read_exact_more(&mut stream, &mut buf, body_len) {
                    return;
                }
                hits.fetch_add(1, Ordering::AcqRel);
                return;
            }
            Action::ReadAndHang => {
                if !read_exact_more(&mut stream, &mut buf, body_len) {
                    return;
                }
                hits.fetch_add(1, Ordering::AcqRel);
                while !stop.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(20));
                }
                return;
            }
            Action::Respond {
                status,
                retry_after,
                body,
                keep_alive,
            } => {
                if !read_exact_more(&mut stream, &mut buf, body_len) {
                    return;
                }
                hits.fetch_add(1, Ordering::AcqRel);
                let conn = if keep_alive { "keep-alive" } else { "close" };
                let ra = retry_after
                    .map(|s| format!("retry-after: {s}\r\n"))
                    .unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 {status} Status\r\n{ra}content-length: {}\r\nconnection: {conn}\r\n\r\n",
                    body.len()
                );
                if stream.write_all(resp.as_bytes()).is_err()
                    || stream.write_all(&body).is_err()
                    || stream.flush().is_err()
                {
                    return;
                }
                if !keep_alive {
                    return;
                }
            }
            Action::RespondWith {
                status,
                header: (h_name, h_val),
                body,
            } => {
                if !read_exact_more(&mut stream, &mut buf, body_len) {
                    return;
                }
                hits.fetch_add(1, Ordering::AcqRel);
                let resp = format!(
                    "HTTP/1.1 {status} Status\r\n{h_name}: {h_val}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                if stream.write_all(resp.as_bytes()).is_err()
                    || stream.write_all(&body).is_err()
                    || stream.flush().is_err()
                {
                    return;
                }
                return;
            }
            Action::RespondDelayedBody {
                status,
                retry_after,
                delay,
                body,
            } => {
                if !read_exact_more(&mut stream, &mut buf, body_len) {
                    return;
                }
                hits.fetch_add(1, Ordering::AcqRel);
                let ra = retry_after
                    .map(|s| format!("retry-after: {s}\r\n"))
                    .unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 {status} Status\r\n{ra}content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
                    return;
                }
                thread::sleep(delay);
                let _ = stream.write_all(&body);
                let _ = stream.flush();
                return;
            }
        }
    }
}

fn closed_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn open_http_transport() -> Arc<Transport> {
    let linked = Linked {
        alias: "engine-fixture-http1",
        plugin: &http1_tx::PLUGIN,
    };
    let image = admit(linked, 10).expect("http1 fixture admitted");
    Arc::new(Transport::open(&image, "listen").expect("http1 transport opens"))
}

fn open_deferred_http_transport() -> Arc<Transport> {
    let linked = Linked {
        alias: "engine-fixture-http1-deferred",
        plugin: &deferred_http1_tx::PLUGIN,
    };
    let image = admit(linked, 13).expect("deferred http1 fixture admitted");
    Arc::new(Transport::open(&image, "listen").expect("deferred http1 transport opens"))
}

fn open_control_only_http_transport() -> Arc<Transport> {
    let linked = Linked {
        alias: "engine-fixture-http1-control-only",
        plugin: &control_only_http1_tx::PLUGIN,
    };
    let image = admit(linked, 14).expect("control-only http1 fixture admitted");
    Arc::new(Transport::open(&image, "listen").expect("control-only http1 transport opens"))
}

fn open_fail_reuse_http_transport() -> Arc<Transport> {
    let linked = Linked {
        alias: "engine-fixture-http1-fail-reuse",
        plugin: &fail_reuse_http1_tx::PLUGIN,
    };
    let image = admit(linked, 15).expect("fail-reuse http1 fixture admitted");
    Arc::new(Transport::open(&image, "listen").expect("fail-reuse http1 transport opens"))
}

fn build_llm_serving_with(
    p1: u16,
    p2: u16,
    transport: Arc<Transport>,
    extra_two_member: &str,
) -> Serving {
    let catalog = format!(
        "primary_p:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{p1}\"\n\
         fallback_p:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{p2}\"\n"
    );
    let cfg = format!(
        "\
config_version: 1
providers:
  primary_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
  fallback_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
pools:
  models:
    m-primary:
      provider: primary_p
    m-fallback:
      provider: fallback_p
  primary:
    members:
      - {{ model: m-primary }}
    on_exhausted:
      fallback_pool: backup
  backup:
    members:
      - {{ model: m-fallback }}
  two_member:
    members:
      - {{ model: m-primary }}
      - {{ model: m-fallback }}
{extra_two_member}"
    );
    let settled =
        busbar_config::load::read_with(&cfg, &catalog, "providers.yaml".into()).expect("settles");
    let plane_img = admit(
        Linked {
            alias: "engine-fixture-llm",
            plugin: &llm_plane::PLUGIN,
        },
        11,
    )
    .expect("llm fixture admitted");
    let plane =
        Plane::open(&plane_img, "pools", b"{}", None, Accept::default()).expect("plane opens");
    let snapshot = Snapshot::compile(&settled, None, plane.describe()).expect("snapshot compiles");
    Serving::new(snapshot, plane, transport)
}

fn build_llm_serving(p1: u16, p2: u16) -> Serving {
    build_llm_serving_with(p1, p2, open_http_transport(), "")
}

fn build_llm_node(p1: u16, p2: u16, head_timeout: Option<Duration>) -> Node {
    build_llm_node_with(p1, p2, head_timeout, open_http_transport(), "")
}

fn build_llm_node_with(
    p1: u16,
    p2: u16,
    head_timeout: Option<Duration>,
    transport: Arc<Transport>,
    extra_two_member: &str,
) -> Node {
    let serving = build_llm_serving_with(p1, p2, transport, extra_two_member);
    let (chain, _) = Chain::open(&[], &[Member::Anonymous], None, None, &|_| 0).expect("chain");
    let mut node = Node::new(vec![serving]).authenticating(chain);
    if let Some(timeout) = head_timeout {
        node = node.upstream_timeout(timeout);
    }
    node.rebind(&[Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![("allowed_pools".to_owned(), vec!["*".to_owned()])],
        group: None,
        admin_scope: None,
    }]);
    node
}

fn build_byok_llm_node(p1: u16) -> Node {
    build_byok_llm_node_with(p1, None)
}

/// As [`build_byok_llm_node`], its members holding the operator's own `credential`.
fn build_byok_llm_node_with(p1: u16, credential: Option<&str>) -> Node {
    let catalog =
        format!("primary_p:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{p1}\"\n");
    let cfg = "\
config_version: 1
auth:
  chain: [anonymous]
providers:
  primary_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
pools:
  models:
    m-byok-a:
      provider: primary_p
    m-byok-b:
      provider: primary_p
  byok:
    upstream_credentials: passthrough
    members:
      - { model: m-byok-a }
      - { model: m-byok-b }
    breaker:
      trip: { consecutive_n: 1 }
";
    let settled =
        busbar_config::load::read_with(cfg, &catalog, "providers.yaml".into()).expect("settles");
    let plane_img = admit(
        Linked {
            alias: "engine-fixture-llm",
            plugin: &llm_plane::PLUGIN,
        },
        11,
    )
    .expect("llm fixture admitted");
    let plane =
        Plane::open(&plane_img, "pools", b"{}", None, Accept::default()).expect("plane opens");
    let spec = PlaneSpec {
        term: "pools".to_owned(),
        members: vec!["/models/*".to_owned()],
        groups: vec!["/*".to_owned()],
        catalog: true,
        legacy: true,
        ..PlaneSpec::default()
    };
    let mut snapshot =
        Snapshot::compile(&settled, Some(&spec), plane.describe()).expect("snapshot compiles");
    for member in &mut snapshot.members {
        member.credential = credential.map(|line| crate::snapshot::Secret(line.to_owned()));
    }
    let (chain, _) = Chain::open(&[], &[Member::Anonymous], None, None, &|_| 0).expect("chain");
    let node =
        Node::new(vec![Serving::new(snapshot, plane, open_http_transport())]).authenticating(chain);
    node.rebind(&[Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![
            ("allowed_pools".to_owned(), vec!["*".to_owned()]),
            ("allow_caller_credential".to_owned(), vec!["*".to_owned()]),
        ],
        group: None,
        admin_scope: None,
    }]);
    node
}

fn build_section_node(p1: u16, p2: u16) -> Node {
    build_section_node_with(p1, p2, "")
}

fn build_section_node_with(p1: u16, p2: u16, extra_primary: &str) -> Node {
    let catalog = format!(
        "primary_p:\n  protocol: mcp\n  base_url: \"http://127.0.0.1:{p1}\"\n\
         fallback_p:\n  protocol: mcp\n  base_url: \"http://127.0.0.1:{p2}\"\n"
    );
    let cfg = format!(
        "\
config_version: 1
providers:
  primary_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
  fallback_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
tools:
  servers:
    s-primary:
      provider: primary_p
    s-fallback:
      provider: fallback_p
  pools:
    primary:
      members: [s-primary, s-fallback]
{extra_primary}"
    );
    let settled =
        busbar_config::load::read_with(&cfg, &catalog, "providers.yaml".into()).expect("settles");
    let plane_img = admit(
        Linked {
            alias: "engine-fixture-section",
            plugin: &section_plane::PLUGIN,
        },
        12,
    )
    .expect("section fixture admitted");
    let plane =
        Plane::open(&plane_img, "tools", b"{}", None, Accept::default()).expect("plane opens");
    let spec = PlaneSpec {
        term: "tools".to_owned(),
        members: vec!["/servers/*".to_owned()],
        groups: vec!["/pools/*".to_owned()],
        catalog: true,
        legacy: false,
        ..PlaneSpec::default()
    };
    let snapshot =
        Snapshot::compile(&settled, Some(&spec), plane.describe()).expect("snapshot compiles");
    let transport = open_http_transport();
    let (chain, _) = Chain::open(&[], &[Member::Anonymous], None, None, &|_| 0).expect("chain");
    let node = Node::new(vec![Serving::new(snapshot, plane, transport)]).authenticating(chain);
    node.rebind(&[Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![("allowed_tools".to_owned(), vec!["*".to_owned()])],
        group: None,
        admin_scope: None,
    }]);
    node
}

fn post_request(path: &str, pool: &str, body: &[u8]) -> Request {
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "POST").expect("method");
    head.put_text(g::H_PATH, path).expect("path");
    head.put_pair(g::PAIR, llm_plane::POOL_HEADER, pool.as_bytes())
        .expect("pool header");
    Request {
        head: head.as_bytes().to_vec(),
        body: body.to_vec(),
        ..Request::default()
    }
}

fn serve_once(node: &Node, req: &Request) -> Capture {
    let mut cap = Capture::default();
    busbar_host::carriers::complete(node.serve(req, &mut cap)).expect("runtime");
    cap
}

/// Serves `count` numbered POSTs to `pool` one after another on one runtime, so an upstream
/// connection kept alive by one request is there for the next.
fn serve_in_turn(node: &Node, pool: &str, count: usize) -> Vec<Capture> {
    busbar_host::carriers::complete(async {
        let mut outs = Vec::new();
        for n in 1..=count {
            let body = format!(r#"{{"n":{n}}}"#);
            let req = post_request("/v1/messages", pool, body.as_bytes());
            let mut cap = Capture::default();
            Box::pin(node.serve(&req, &mut cap)).await;
            outs.push(cap);
        }
        outs
    })
    .expect("runtime")
}

fn ok_fallback() -> MockServer {
    MockServer::start(
        Vec::new(),
        Action::Respond {
            status: 200,
            retry_after: None,
            body: b"from-fallback".to_vec(),
            keep_alive: false,
        },
    )
}

#[test]
fn post_write_eof_does_not_fail_over_to_fallback_pool() {
    // Exact GitHub #1875 scenario: one-member pool with on_exhausted.fallback_pool;
    // primary reads the full POST /v1/messages request and closes without answering.
    let primary = MockServer::start(Vec::new(), Action::ReadAndEof);
    let fallback = ok_fallback();
    let node = build_llm_node(primary.port, fallback.port, None);
    let req = post_request(
        "/v1/messages",
        "primary",
        br#"{"model":"primary","messages":[{"role":"user","content":"hello"}]}"#,
    );
    let out = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1, "primary must have read the request");
    assert_eq!(
        fallback.hits(),
        0,
        "fallback pool must NOT receive a request after primary already read it"
    );
    assert_eq!(out.status, 502, "post-write EOF must return 502");
}

#[test]
fn post_write_eof_does_not_fail_over_within_two_member_pool() {
    let primary = MockServer::start(Vec::new(), Action::ReadAndEof);
    let fallback = ok_fallback();
    let node = build_llm_node(primary.port, fallback.port, None);
    let req = post_request(
        "/v1/messages",
        "two_member",
        br#"{"model":"two_member","messages":[{"role":"user","content":"hello"}]}"#,
    );
    let out = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1);
    assert_eq!(
        fallback.hits(),
        0,
        "second pool member must NOT receive a request after primary already read it"
    );
    assert_eq!(out.status, 502);
}

#[test]
fn post_write_reset_does_not_fail_over_to_fallback() {
    let primary = MockServer::start(Vec::new(), Action::PartialReadReset);
    let fallback = ok_fallback();
    let node = build_llm_node(primary.port, fallback.port, None);
    let large_body = vec![b'a'; 32 * 1024];
    let req = post_request("/v1/messages", "primary", &large_body);
    let out = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1);
    assert_eq!(
        fallback.hits(),
        0,
        "post-write connection reset must NOT fail over to fallback"
    );
    assert_eq!(out.status, 502);
}

#[test]
fn post_write_head_timeout_does_not_fail_over_to_fallback() {
    let primary = MockServer::start(Vec::new(), Action::ReadAndHang);
    let fallback = ok_fallback();
    let node = build_llm_node(primary.port, fallback.port, Some(Duration::from_secs(1)));
    let req = post_request(
        "/v1/messages",
        "primary",
        br#"{"model":"primary","messages":[{"role":"user","content":"slow"}]}"#,
    );
    let out = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1);
    assert_eq!(
        fallback.hits(),
        0,
        "post-write head timeout must NOT fail over to fallback"
    );
    assert_eq!(out.status, 504, "post-write head timeout must return 504");
}

#[test]
fn reused_keepalive_post_write_eof_does_not_replay_or_fail_over() {
    // `two_member` weighs its members equally, so its lead alternates: one turn goes to the
    // fallback member before the primary, and its kept-alive connection, leads again.
    for (pool, fallback_turns) in [("primary", 0), ("two_member", 1)] {
        let primary = MockServer::start(
            vec![
                Action::Respond {
                    status: 200,
                    retry_after: None,
                    body: b"ok-1".to_vec(),
                    keep_alive: true,
                },
                Action::ReadAndEof,
            ],
            Action::ReadAndEof,
        );
        let fallback = ok_fallback();
        let node = build_llm_node(primary.port, fallback.port, None);
        let outs = serve_in_turn(&node, pool, fallback_turns + 2);
        let (last, before) = outs.split_last().expect("answers");
        assert_eq!(before[0].status, 200, "pool {pool}");
        assert_eq!(before[0].body, b"ok-1", "pool {pool}");
        for out in &before[1..] {
            assert_eq!(out.body, b"from-fallback", "pool {pool}");
        }
        assert_eq!(
            primary.conns(),
            1,
            "pool {pool}: the last request must reuse the keep-alive connection and never dial a silent retry"
        );
        assert_eq!(
            primary.hits(),
            2,
            "pool {pool}: primary must NOT receive a third request"
        );
        assert_eq!(
            fallback.hits(),
            fallback_turns,
            "pool {pool}: fallback must NOT receive the request primary already read"
        );
        assert_eq!(last.status, 502, "pool {pool}");
    }
}

#[test]
fn redirect_303_does_not_replay_post_to_fallback() {
    for pool in ["primary", "two_member"] {
        let primary = MockServer::start(
            Vec::new(),
            Action::Respond {
                status: 303,
                retry_after: None,
                body: Vec::new(),
                keep_alive: false,
            },
        );
        let fallback = ok_fallback();
        let node = build_llm_node(primary.port, fallback.port, None);
        let req = post_request("/v1/messages", pool, br#"{"op":"create"}"#);
        let out = serve_once(&node, &req);
        assert_eq!(primary.hits(), 1, "pool {pool}");
        assert_eq!(
            fallback.hits(),
            0,
            "303 See Other on {pool} must NOT replay POST onto fallback"
        );
        assert_eq!(out.status, 502, "303 redirect on {pool}");
    }
}

#[test]
fn generic_500_does_not_replay_post_to_fallback() {
    for pool in ["primary", "two_member"] {
        let primary = MockServer::start(
            Vec::new(),
            Action::Respond {
                status: 500,
                retry_after: None,
                body: b"{}".to_vec(),
                keep_alive: false,
            },
        );
        let fallback = ok_fallback();
        let node = build_llm_node(primary.port, fallback.port, None);
        let req = post_request("/v1/messages", pool, br#"{"op":"charge"}"#);
        let out = serve_once(&node, &req);
        assert_eq!(primary.hits(), 1, "pool {pool}");
        assert_eq!(
            fallback.hits(),
            0,
            "generic HTTP 500 on {pool} must NOT replay POST onto fallback"
        );
        assert_eq!(out.status, 502, "generic 500 on {pool}");
    }
}

#[test]
fn non_legacy_section_pool_fails_over_on_429_529_503_and_stops_on_post_write_eof() {
    for status in [429u16, 529, 503] {
        let primary = MockServer::start(
            Vec::new(),
            Action::Respond {
                status,
                retry_after: Some(2),
                body: b"{}".to_vec(),
                keep_alive: false,
            },
        );
        let fallback = ok_fallback();
        let node = build_section_node(primary.port, fallback.port);
        let req = post_request("/v1/call", "primary", br#"{"tool":"ping"}"#);
        let out = serve_once(&node, &req);
        assert_eq!(primary.hits(), 1, "section status {status}");
        assert_eq!(
            fallback.hits(),
            1,
            "non-legacy section pool must fail over on explicit HTTP {status} refusal"
        );
        assert_eq!(out.status, 200);
        assert_eq!(out.body, b"from-fallback");
    }

    let primary = MockServer::start(Vec::new(), Action::ReadAndEof);
    let fallback = ok_fallback();
    let node = build_section_node(primary.port, fallback.port);
    let req = post_request("/v1/call", "primary", br#"{"tool":"charge"}"#);
    let out = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1);
    assert_eq!(
        fallback.hits(),
        0,
        "non-legacy section pool must NOT fail over on post-write EOF"
    );
    assert_eq!(out.status, 502);
}

#[test]
fn deferred_transport_write_post_write_eof_does_not_fail_over() {
    for pool in ["primary", "two_member"] {
        let primary = MockServer::start(Vec::new(), Action::ReadAndEof);
        let fallback = ok_fallback();
        let node = build_llm_node_with(
            primary.port,
            fallback.port,
            None,
            open_deferred_http_transport(),
            "",
        );
        let req = post_request("/v1/messages", pool, br#"{"op":"deferred"}"#);
        let out = serve_once(&node, &req);
        assert_eq!(primary.hits(), 1, "pool {pool}");
        assert_eq!(
            fallback.hits(),
            0,
            "deferred transport write on {pool} must NOT fail over after post-write EOF"
        );
        assert_eq!(out.status, 502, "deferred EOF {pool}");
    }
}

#[test]
fn http_500_with_fc_context_length_does_not_fail_over_or_skip_breaker() {
    for mode in ["context_length", "hard_context_length", "retry_elsewhere"] {
        let primary = MockServer::start(
            Vec::new(),
            Action::RespondWith {
                status: 500,
                header: ("x-test-500-class", mode),
                body: b"{}".to_vec(),
            },
        );
        let fallback = ok_fallback();
        let node = build_llm_node_with(
            primary.port,
            fallback.port,
            None,
            open_http_transport(),
            "    breaker:\n      trip: { consecutive_n: 1 }\n",
        );
        let req = post_request("/v1/messages", "two_member", br#"{"op":"charge"}"#);
        let out1 = serve_once(&node, &req);
        assert_eq!(primary.hits(), 1, "mode {mode} req1");
        assert_eq!(
            fallback.hits(),
            0,
            "HTTP 500 with {mode} must NOT replay POST onto fallback"
        );
        assert_eq!(out1.status, 502, "mode {mode} req1");

        // The 500 must also penalize the primary lane so the next request skips it.
        let out2 = serve_once(&node, &req);
        assert_eq!(
            primary.hits(),
            1,
            "HTTP 500 with {mode} must trip primary breaker for next request"
        );
        assert_eq!(fallback.hits(), 1, "mode {mode} req2");
        assert_eq!(out2.status, 200, "mode {mode} req2");
        assert_eq!(out2.body, b"from-fallback");
    }
}

/// A member that refuses a call for its own unpaid bill did not run it: the next member gets it.
#[test]
fn http_402_from_a_member_that_is_down_fails_over() {
    let primary = MockServer::start(
        Vec::new(),
        Action::Respond {
            status: 402,
            retry_after: None,
            body: b"{}".to_vec(),
            keep_alive: false,
        },
    );
    let fallback = ok_fallback();
    let node = build_llm_node(primary.port, fallback.port, None);
    let req = post_request("/v1/messages", "two_member", br#"{"op":"charge"}"#);
    let out = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1);
    assert_eq!((out.status, fallback.hits()), (200, 1));
    assert_eq!(out.body, b"from-fallback");
}

#[test]
fn outer_failover_budget_expiry_after_write_returns_504_and_penalizes_lane() {
    // Default head timeout is 300s; outer failover budget is 1s so it expires first.
    let primary = MockServer::start(Vec::new(), Action::ReadAndHang);
    let fallback = ok_fallback();
    let node = build_llm_node_with(
        primary.port,
        fallback.port,
        None,
        open_http_transport(),
        "    failover: { timeout_secs: 1 }\n    breaker:\n      trip: { consecutive_n: 1 }\n",
    );
    let req = post_request("/v1/messages", "two_member", br#"{"op":"slow"}"#);
    let out1 = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1, "primary must have read the request");
    assert_eq!(
        fallback.hits(),
        0,
        "outer budget expiry after write must NOT fail over to fallback"
    );
    assert_eq!(
        out1.status, 504,
        "outer budget expiry after write must return 504, not 503"
    );

    // The post-write timeout must penalize primary so the next request skips it.
    let out2 = serve_once(&node, &req);
    assert_eq!(
        primary.hits(),
        1,
        "outer budget expiry after write must trip primary breaker"
    );
    assert_eq!(fallback.hits(), 1);
    assert_eq!(out2.status, 200);
    assert_eq!(out2.body, b"from-fallback");
}

#[test]
fn multi_exchange_later_refusal_does_not_replay_executed_first_exchange() {
    let primary = MockServer::start(
        vec![
            Action::RespondWith {
                status: 200,
                header: ("x-test-open-followup", "1"),
                body: b"first-done".to_vec(),
            },
            Action::Respond {
                status: 400,
                retry_after: None,
                body: b"{}".to_vec(),
                keep_alive: false,
            },
        ],
        Action::Respond {
            status: 400,
            retry_after: None,
            body: b"{}".to_vec(),
            keep_alive: false,
        },
    );
    let fallback = ok_fallback();
    let node = build_llm_node(primary.port, fallback.port, None);
    let req = post_request("/v1/messages", "two_member", br#"{"op":"mutate"}"#);
    let out = serve_once(&node, &req);
    assert_eq!(primary.hits(), 2, "primary serves both");
    assert_eq!(
        fallback.hits(),
        0,
        "later exchange 400 must NOT replay already-executed exchange 0 onto fallback"
    );
    assert_eq!(out.status, 502);
}

#[test]
fn conflicting_ok_and_retry_verdicts_fail_closed_in_both_orders() {
    for mode in [
        "ok_then_retry",
        "retry_then_ok",
        "relay_then_retry",
        "retry_then_relay",
    ] {
        let primary = MockServer::start(
            Vec::new(),
            Action::RespondWith {
                status: 400,
                header: ("x-test-400-class", mode),
                body: b"{}".to_vec(),
            },
        );
        let fallback = ok_fallback();
        let node = build_llm_node(primary.port, fallback.port, None);
        let req = post_request("/v1/messages", "primary", br#"{"op":"charge"}"#);
        let out = serve_once(&node, &req);
        assert_eq!(primary.hits(), 1, "mode {mode}");
        assert_eq!(
            fallback.hits(),
            0,
            "contradictory {mode} attempt verdicts must fail closed"
        );
        assert_eq!(out.status, 502, "mode {mode}");
    }
}

#[test]
fn passthrough_byok_401_does_not_fail_over_or_penalize_lane() {
    let primary = MockServer::start(
        vec![
            Action::Respond {
                status: 401,
                retry_after: None,
                body: b"{}".to_vec(),
                keep_alive: false,
            },
            Action::Respond {
                status: 200,
                retry_after: None,
                body: b"ok-good-key".to_vec(),
                keep_alive: false,
            },
        ],
        Action::Respond {
            status: 200,
            retry_after: None,
            body: b"ok-good-key".to_vec(),
            keep_alive: false,
        },
    );
    let node = build_byok_llm_node(primary.port);
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "POST").expect("method");
    head.put_text(g::H_PATH, "/v1/messages").expect("path");
    head.put_pair(g::PAIR, llm_plane::POOL_HEADER, b"byok")
        .expect("pool header");
    head.put_pair(g::PAIR, "x-upstream-key", b"sk-caller-bad")
        .expect("caller key");
    let req = Request {
        head: head.as_bytes().to_vec(),
        body: br#"{"op":"hi"}"#.to_vec(),
        ..Request::default()
    };
    let out1 = serve_once(&node, &req);
    assert_eq!(
        primary.hits(),
        1,
        "passthrough 401 must end the walk at the first member"
    );
    assert_eq!(out1.status, 401, "byok must return 401");

    // Caller's bad key must NOT trip the shared member's consecutive_n=1 breaker.
    let out2 = serve_once(&node, &req);
    assert_eq!(primary.hits(), 2, "primary stays usable");
    assert_eq!(out2.status, 200);
    assert_eq!(out2.body, b"ok-good-key");
}

#[test]
fn pre_write_connect_refused_fails_over_to_fallback() {
    let fallback = ok_fallback();
    let closed_port = closed_loopback_port();
    let node = build_llm_node(closed_port, fallback.port, None);
    for pool in ["primary", "two_member"] {
        let req = post_request("/v1/messages", pool, br#"{"hello":"world"}"#);
        let out = serve_once(&node, &req);
        assert_eq!(
            out.status, 200,
            "connect refused on {pool} must fail over cleanly"
        );
        assert_eq!(out.body, b"from-fallback");
    }
    assert_eq!(fallback.hits(), 2);
}

#[test]
fn explicit_provider_refusals_429_529_503_fail_over_to_fallback() {
    for status in [429u16, 529, 503] {
        for (pool, other) in [("primary", "two_member"), ("two_member", "primary")] {
            let primary = MockServer::start(
                Vec::new(),
                Action::Respond {
                    status,
                    retry_after: Some(30),
                    body: b"{}".to_vec(),
                    keep_alive: false,
                },
            );
            let fallback = ok_fallback();
            let node = build_llm_node(primary.port, fallback.port, None);
            let req = post_request("/v1/messages", pool, br#"{"hello":"world"}"#);
            let out = serve_once(&node, &req);
            assert_eq!(
                out.status, 200,
                "explicit HTTP {status} refusal on {pool} must fail over to fallback"
            );
            assert_eq!(out.body, b"from-fallback");
            assert_eq!(primary.hits(), 1, "status {status} on {pool}");
            assert_eq!(fallback.hits(), 1, "status {status} on {pool}");

            // The provider's `Retry-After` is a per-lane cooldown, and a lane is shared by every
            // pool that uses it (docs/configuration.md, "Cooldown details").
            let req = post_request("/v1/messages", other, br#"{"hello":"world"}"#);
            let out = serve_once(&node, &req);
            assert_eq!(out.status, 200, "status {status} on {other}");
            assert_eq!(out.body, b"from-fallback");
            assert_eq!(
                primary.hits(),
                1,
                "{other} must not send to a lane {pool} saw refuse {status} with Retry-After"
            );
            assert_eq!(fallback.hits(), 2, "status {status} on {other}");
        }
    }
}

#[test]
fn plane_classified_pre_execution_refusal_fc_context_length_fails_over_to_fallback() {
    let primary = MockServer::start(
        Vec::new(),
        Action::Respond {
            status: 400,
            retry_after: None,
            body: b"{}".to_vec(),
            keep_alive: false,
        },
    );
    let fallback = ok_fallback();
    let node = build_llm_node(primary.port, fallback.port, None);
    let req = post_request("/v1/messages", "primary", br#"{"hello":"world"}"#);
    let out = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1);
    assert_eq!(fallback.hits(), 1);
    assert_eq!(out.status, 200);
    assert_eq!(out.body, b"from-fallback");
}

#[test]
fn conflicting_400_attempt_classes_fail_closed() {
    let primary = MockServer::start(
        Vec::new(),
        Action::RespondWith {
            status: 400,
            header: ("x-test-400-class", "conflict"),
            body: b"{}".to_vec(),
        },
    );
    let fallback = ok_fallback();
    let node = build_llm_node(primary.port, fallback.port, None);
    let req = post_request("/v1/messages", "primary", br#"{"hello":"world"}"#);
    let out = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1);
    assert_eq!(
        fallback.hits(),
        0,
        "conflicting safe + unsafe ATT_RETRY records must fail closed"
    );
    assert_eq!(out.status, 502);
}

#[test]
fn control_only_write_before_failure_still_fails_over() {
    http1_tx::CONTROL_FAIL_FIRST.store(true, Ordering::Release);
    let primary = MockServer::start(Vec::new(), Action::ReadAndEof);
    let fallback = ok_fallback();
    let node = build_llm_node_with(
        primary.port,
        fallback.port,
        None,
        open_control_only_http_transport(),
        "",
    );
    let req = post_request("/v1/messages", "two_member", br#"{"op":"ctrl"}"#);
    let out = serve_once(&node, &req);
    primary.wait_conns(1);
    assert_eq!(primary.conns(), 1, "primary accepted control conn");
    assert_eq!(primary.hits(), 0, "no request bytes reached primary");
    assert_eq!(
        fallback.hits(),
        1,
        "stream-0 control-only write must still fail over safely"
    );
    assert_eq!(out.status, 200);
    assert_eq!(out.body, b"from-fallback");
}

#[test]
fn reused_keepalive_zero_byte_write_failure_recovers_on_fresh_dial() {
    // As above: `two_member` spends one turn on the fallback before the primary leads again.
    for (pool, fallback_turns) in [("primary", 0), ("two_member", 1)] {
        let primary = MockServer::start(
            vec![Action::Respond {
                status: 200,
                retry_after: None,
                body: b"ok-1".to_vec(),
                keep_alive: true,
            }],
            Action::Respond {
                status: 200,
                retry_after: None,
                body: b"ok-2".to_vec(),
                keep_alive: false,
            },
        );
        let fallback = ok_fallback();
        let node = build_llm_node_with(
            primary.port,
            fallback.port,
            None,
            open_fail_reuse_http_transport(),
            "",
        );
        let outs = serve_in_turn(&node, pool, fallback_turns + 2);
        let (last, before) = outs.split_last().expect("answers");
        assert_eq!(before[0].status, 200, "pool {pool}");
        assert_eq!(before[0].body, b"ok-1", "pool {pool}");
        for out in &before[1..] {
            assert_eq!(out.body, b"from-fallback", "pool {pool}");
        }
        assert_eq!(
            last.status, 200,
            "pool {pool}: zero-byte reuse err recovers"
        );
        assert_eq!(last.body, b"ok-2", "pool {pool}");
        assert_eq!(
            primary.conns(),
            2,
            "pool {pool}: fresh dial after stale reuse"
        );
        assert_eq!(primary.hits(), 2, "pool {pool}");
        assert_eq!(
            fallback.hits(),
            fallback_turns,
            "pool {pool}: same member recovered cleanly"
        );
    }
}

#[test]
fn section_plane_generic_500_renders_500_without_replay_and_trips_breaker() {
    let primary = MockServer::start(
        Vec::new(),
        Action::Respond {
            status: 500,
            retry_after: None,
            body: b"tool-err".to_vec(),
            keep_alive: false,
        },
    );
    let fallback = ok_fallback();
    let node = build_section_node_with(
        primary.port,
        fallback.port,
        "      breaker:\n        trip: { consecutive_n: 1 }\n",
    );
    let req = post_request("/v1/call", "primary", br#"{"tool":"charge"}"#);
    let out1 = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1);
    assert_eq!(
        fallback.hits(),
        0,
        "section plane 500 must NOT replay onto fallback"
    );
    assert_eq!(out1.status, 500);
    assert_eq!(out1.body, b"tool-err");

    // Breaker recorded the 500 so the next request routes straight to fallback.
    let out2 = serve_once(&node, &req);
    assert_eq!(primary.hits(), 1, "tripped primary skipped");
    assert_eq!(fallback.hits(), 1);
    assert_eq!(out2.status, 200);
    assert_eq!(out2.body, b"from-fallback");
}

#[test]
fn active_health_probe_delivers_429_503_529_to_plane_without_interception() {
    for status in [429u16, 503, 529] {
        llm_plane::LAST_PROBE_STATUS.store(0, Ordering::Release);
        let primary = MockServer::start(
            Vec::new(),
            Action::Respond {
                status,
                retry_after: Some(5),
                body: b"{}".to_vec(),
                keep_alive: false,
            },
        );
        let fallback = ok_fallback();
        let serving = build_llm_serving(primary.port, fallback.port);
        assert_ne!(
            serving.plane.methods() & busbar_plugin_sdk::plane::M_PROBE,
            0,
            "probe fixture must declare M_PROBE"
        );
        let member = serving
            .snapshot
            .members
            .iter()
            .find(|m| m.name == "m-primary")
            .expect("m-primary member");
        let healthy = busbar_host::carriers::complete(crate::exchange::probe(&serving, member))
            .expect("runtime")
            .expect("probe completes");
        assert_eq!(primary.hits(), 1, "probe {status}");
        assert!(healthy, "probe {status} must yield F_PROBE_OK=1");
        assert_eq!(
            llm_plane::LAST_PROBE_STATUS.load(Ordering::Acquire),
            u32::from(status),
            "probe {status} must reach the plane unintercepted"
        );
    }
}

#[path = "failover_audit_tests.rs"]
mod audit_w1;

#[test]
fn attempt_timeout_ms_bounds_hanging_upstream_and_fails_over_in_flight() {
    for pool in [
        "member_timeout",
        "pool_timeout",
        "override_timeout",
        "multi_member_timeout",
    ] {
        let primary = MockServer::start(Vec::new(), Action::ReadAndHang);
        let fallback = ok_fallback();
        let catalog = format!(
            "primary_p:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{}\"\n\
             fallback_p:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{}\"\n",
            primary.port, fallback.port
        );
        let cfg = "\
config_version: 1
providers:
  primary_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
  fallback_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
pools:
  models:
    m-hang:
      provider: primary_p
      attempt_timeout_ms: 150
    m-plain:
      provider: primary_p
    m-slow:
      provider: primary_p
      attempt_timeout_ms: 10000
    m-fallback:
      provider: fallback_p
  backup:
    members:
      - { model: m-fallback }
  member_timeout:
    members:
      - { model: m-hang }
    breaker:
      trip: { consecutive_n: 1 }
    on_exhausted:
      fallback_pool: backup
  pool_timeout:
    attempt_timeout_ms: 150
    members:
      - { model: m-plain }
    breaker:
      trip: { consecutive_n: 1 }
    on_exhausted:
      fallback_pool: backup
  override_timeout:
    members:
      - { model: m-slow, attempt_timeout_ms: 150 }
    breaker:
      trip: { consecutive_n: 1 }
    on_exhausted:
      fallback_pool: backup
  multi_member_timeout:
    members:
      - { model: m-hang }
      - { model: m-fallback }
    breaker:
      trip: { consecutive_n: 1 }
";
        let settled = busbar_config::load::read_with(cfg, &catalog, "providers.yaml".into())
            .expect("settles");
        let plane_img = admit(
            Linked {
                alias: "engine-fixture-llm",
                plugin: &llm_plane::PLUGIN,
            },
            11,
        )
        .expect("llm fixture admitted");
        let plane =
            Plane::open(&plane_img, "pools", b"{}", None, Accept::default()).expect("plane opens");
        let snapshot =
            Snapshot::compile(&settled, None, plane.describe()).expect("snapshot compiles");
        let serving = Serving::new(snapshot, plane, open_http_transport());
        let (chain, _) = Chain::open(&[], &[Member::Anonymous], None, None, &|_| 0).expect("chain");
        // Global head_timeout is 3 s so an ignored 150 ms attempt_timeout_ms fails quickly on RED.
        let node = Node::new(vec![serving])
            .authenticating(chain)
            .upstream_timeout(Duration::from_secs(3));
        node.rebind(&[Binding {
            member: "anonymous".to_owned(),
            role: "*".to_owned(),
            grants: vec![("allowed_pools".to_owned(), vec!["*".to_owned()])],
            group: None,
            admin_scope: None,
        }]);

        let req = post_request("/v1/messages", pool, br#"{"op":"hang"}"#);
        let started = std::time::Instant::now();
        let out1 = serve_once(&node, &req);
        let elapsed = started.elapsed();

        assert_eq!(primary.hits(), 1, "pool {pool}: primary must be attempted");
        assert_eq!(
            fallback.hits(),
            1,
            "pool {pool}: explicit attempt_timeout_ms expiry must fail over in-flight to next member/fallback"
        );
        assert_eq!(
            out1.status, 200,
            "pool {pool}: in-flight failover must return 200"
        );
        assert_eq!(
            out1.body, b"from-fallback",
            "pool {pool}: in-flight failover body"
        );
        assert!(
            elapsed < Duration::from_millis(1500),
            "pool {pool}: attempt_timeout_ms=150 must bound pre-header wait (took {elapsed:?})"
        );

        // The timed-out attempt tripped the lane breaker so the next request skips primary.
        let out2 = serve_once(&node, &req);
        assert_eq!(
            primary.hits(),
            1,
            "pool {pool}: tripped primary must be skipped"
        );
        assert_eq!(
            fallback.hits(),
            2,
            "pool {pool}: fallback must serve after trip"
        );
        assert_eq!(out2.status, 200, "pool {pool}: fallback must return 200");
        assert_eq!(out2.body, b"from-fallback", "pool {pool}: fallback body");
    }

    // Solo pool with no fallback member still returns 504 within attempt_timeout_ms.
    let solo = MockServer::start(Vec::new(), Action::ReadAndHang);
    let catalog = format!(
        "solo_p:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{}\"\n",
        solo.port
    );
    let cfg = "\
config_version: 1
providers:
  solo_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
pools:
  models:
    m-solo:
      provider: solo_p
      attempt_timeout_ms: 150
  solo_pool:
    members:
      - { model: m-solo }
";
    let settled =
        busbar_config::load::read_with(cfg, &catalog, "providers.yaml".into()).expect("settles");
    let plane_img = admit(
        Linked {
            alias: "engine-fixture-llm",
            plugin: &llm_plane::PLUGIN,
        },
        11,
    )
    .expect("llm fixture admitted");
    let plane =
        Plane::open(&plane_img, "pools", b"{}", None, Accept::default()).expect("plane opens");
    let snapshot = Snapshot::compile(&settled, None, plane.describe()).expect("snapshot compiles");
    let serving = Serving::new(snapshot, plane, open_http_transport());
    let (chain, _) = Chain::open(&[], &[Member::Anonymous], None, None, &|_| 0).expect("chain");
    let node = Node::new(vec![serving])
        .authenticating(chain)
        .upstream_timeout(Duration::from_secs(3));
    node.rebind(&[Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![("allowed_pools".to_owned(), vec!["*".to_owned()])],
        group: None,
        admin_scope: None,
    }]);
    let req = post_request("/v1/messages", "solo_pool", br#"{"op":"hang"}"#);
    let started = std::time::Instant::now();
    let out = serve_once(&node, &req);
    assert_eq!(solo.hits(), 1);
    assert_eq!(out.status, 504, "exhausted attempt_timeout_ms returns 504");
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "solo attempt_timeout_ms=150 must bound pre-header wait"
    );
}

#[test]
fn attempt_timeout_ms_enforced_on_second_hop_and_fails_over_to_third() {
    let first_err = MockServer::start(
        Vec::new(),
        Action::Respond {
            status: 503,
            retry_after: None,
            body: b"overloaded".to_vec(),
            keep_alive: false,
        },
    );
    let second_hang = MockServer::start(Vec::new(), Action::ReadAndHang);
    let third_ok = ok_fallback();
    let catalog = format!(
        "p1:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{}\"\n\
         p2:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{}\"\n\
         p3:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{}\"\n",
        first_err.port, second_hang.port, third_ok.port
    );
    let cfg = "\
config_version: 1
providers:
  p1:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
  p2:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
  p3:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
pools:
  models:
    m-err:
      provider: p1
    m-hang:
      provider: p2
      attempt_timeout_ms: 150
    m-ok:
      provider: p3
  three_hop:
    members:
      - m-err
      - m-hang
      - m-ok
    failover:
      max_hops: 3
      timeout_secs: 10
";
    let settled =
        busbar_config::load::read_with(cfg, &catalog, "providers.yaml".into()).expect("settles");
    let plane_img = admit(
        Linked {
            alias: "engine-fixture-llm",
            plugin: &llm_plane::PLUGIN,
        },
        11,
    )
    .expect("llm fixture admitted");
    let plane =
        Plane::open(&plane_img, "pools", b"{}", None, Accept::default()).expect("plane opens");
    let snapshot = Snapshot::compile(&settled, None, plane.describe()).expect("snapshot compiles");
    let serving = Serving::new(snapshot, plane, open_http_transport());
    let (chain, _) = Chain::open(&[], &[Member::Anonymous], None, None, &|_| 0).expect("chain");
    let node = Node::new(vec![serving])
        .authenticating(chain)
        .upstream_timeout(Duration::from_secs(3));
    node.rebind(&[Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![("allowed_pools".to_owned(), vec!["*".to_owned()])],
        group: None,
        admin_scope: None,
    }]);

    let req = post_request("/v1/messages", "three_hop", br#"{"op":"three_hop"}"#);
    let started = std::time::Instant::now();
    let out = serve_once(&node, &req);
    let elapsed = started.elapsed();

    assert_eq!(first_err.hits(), 1, "hop 1 must hit m-err");
    assert_eq!(second_hang.hits(), 1, "hop 2 must hit m-hang");
    assert_eq!(
        third_ok.hits(),
        1,
        "hop 2 attempt_timeout_ms expiry must fail over to hop 3"
    );
    assert_eq!(out.status, 200);
    assert_eq!(out.body, b"from-fallback");
    assert!(
        elapsed < Duration::from_millis(1500),
        "second-hop attempt_timeout_ms=150 must bound pre-header wait (took {elapsed:?})"
    );
}

#[test]
fn attempt_timeout_ms_does_not_cut_slow_body_or_retryable_error_body() {
    let slow_ok = MockServer::start(
        Vec::new(),
        Action::RespondDelayedBody {
            status: 200,
            retry_after: None,
            delay: Duration::from_millis(300),
            body: b"slow-ok-body".to_vec(),
        },
    );
    let slow_502 = MockServer::start(
        Vec::new(),
        Action::RespondDelayedBody {
            status: 502,
            retry_after: None,
            delay: Duration::from_millis(300),
            body: b"slow-502-error-body".to_vec(),
        },
    );
    let catalog = format!(
        "ok_p:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{}\"\n\
         err_p:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{}\"\n",
        slow_ok.port, slow_502.port
    );
    let cfg = "\
config_version: 1
providers:
  ok_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
  err_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback test mock\"
    allow_private: true
pools:
  models:
    m-slow-ok:
      provider: ok_p
      attempt_timeout_ms: 150
    m-slow-502:
      provider: err_p
      attempt_timeout_ms: 150
  slow_ok_pool:
    members:
      - { model: m-slow-ok }
  slow_err_pool:
    members:
      - { model: m-slow-502 }
";
    let settled =
        busbar_config::load::read_with(cfg, &catalog, "providers.yaml".into()).expect("settles");
    let plane_img = admit(
        Linked {
            alias: "engine-fixture-llm",
            plugin: &llm_plane::PLUGIN,
        },
        11,
    )
    .expect("llm fixture admitted");
    let plane =
        Plane::open(&plane_img, "pools", b"{}", None, Accept::default()).expect("plane opens");
    let snapshot = Snapshot::compile(&settled, None, plane.describe()).expect("snapshot compiles");
    let serving = Serving::new(snapshot, plane, open_http_transport());
    let (chain, _) = Chain::open(&[], &[Member::Anonymous], None, None, &|_| 0).expect("chain");
    let node = Node::new(vec![serving])
        .authenticating(chain)
        .upstream_timeout(Duration::from_secs(3));
    node.rebind(&[Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![("allowed_pools".to_owned(), vec!["*".to_owned()])],
        group: None,
        admin_scope: None,
    }]);

    // 200 OK headers arrive immediately, body takes 300 ms (> 150 ms attempt_timeout_ms).
    let ok_req = post_request("/v1/messages", "slow_ok_pool", br#"{"op":"slow_ok"}"#);
    let ok_out = serve_once(&node, &ok_req);
    assert_eq!(slow_ok.hits(), 1);
    assert_eq!(ok_out.status, 200);
    assert_eq!(
        ok_out.body, b"slow-ok-body",
        "attempt_timeout_ms must not cut a 200 body after headers arrive"
    );

    // Retryable 502 headers arrive immediately, error body takes 300 ms (> 150 ms attempt_timeout_ms).
    let err_req = post_request("/v1/messages", "slow_err_pool", br#"{"op":"slow_502"}"#);
    let err_out = serve_once(&node, &err_req);
    assert_eq!(slow_502.hits(), 1);
    assert_eq!(
        err_out.status, 502,
        "attempt_timeout_ms must stop applying once retryable error headers arrive (must not become 504)"
    );
    assert_eq!(
        err_out.body, b"slow-502-error-body",
        "retryable error body must be delivered intact after headers arrive within attempt_timeout_ms"
    );
}
