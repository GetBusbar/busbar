// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression tests for GitHub #1874: upstream error pass-through, `Retry-After` preservation
//! (same-dialect and cross-dialect), stalled/interrupted error failover, breaker backoff honoring,
//! and genuine gateway shedding through `Node::serve` and `exchange::run`.

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_host::carriers::{Exchange as _, Request, Respond};
use busbar_host::egress::Accept;
use busbar_host::kinds::{Plane as HostPlane, Transport as HostTransport};
use busbar_host::{admit, Linked};
use busbar_plugin_sdk::codes::route::METHOD_POST;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport as tp;

use crate::snapshot::{Member, Route, Set, Snapshot};
use crate::{Node, Serving};

const ROOT_TERM: &str = "pools";
const ROUTE_ID: u32 = 1;
const ROUTE_PATH: &str = "/v1/messages";
const TARGET_HEADER: &str = "x-test-target";
const OMIT_REPLAY_RA_HEADER: &str = "x-test-omit-replay-retry-after";
const REWRITE_RA_HEADER: &str = "x-test-rewrite-retry-after";
const BODY_ONLY_RA_HEADER: &str = "x-test-body-only-retry-after";
const WAKE_AT_HEADER: &str = "x-test-wake-at";
const NO_SAVE_HEADER: &str = "x-test-no-save";
const HEAD_SAVE_HEADER: &str = "x-test-head-save";
const PROVIDER_HEADER: &str = "x-test-provider";
const UPSTREAM_HEADER: &str = "x-test-upstream";

mod fixture_plane {
    use busbar_plugin_sdk::codes::route::METHOD_POST;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::{Host, HostExt as _};
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer as _};
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::vocab::route1::{self, Has};
    use busbar_plugin_sdk::Plane;

    use super::{
        BODY_ONLY_RA_HEADER, HEAD_SAVE_HEADER, NO_SAVE_HEADER, OMIT_REPLAY_RA_HEADER,
        PROVIDER_HEADER, REWRITE_RA_HEADER, ROOT_TERM, ROUTE_ID, ROUTE_PATH, TARGET_HEADER,
        UPSTREAM_HEADER, WAKE_AT_HEADER,
    };

    struct SavedFailure {
        status: u32,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
    }

    #[derive(Default)]
    pub(super) struct PlaneSession {
        cur_status: u32,
        cur_headers: Vec<(String, Vec<u8>)>,
        cur_body: Vec<u8>,
        attempted: Vec<String>,
        omit_replay_ra: bool,
        rewrite_ra: bool,
        body_only_ra: bool,
        wake_at: bool,
        no_save: bool,
        head_save: bool,
        saved: Option<SavedFailure>,
        responded: bool,
    }

    pub(super) struct SavedFailurePlane;

    impl Open for SavedFailurePlane {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            use busbar_plugin_sdk::plane::DescribeExt as _;
            d.schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, ROOT_TERM)
                .upstream_path("/models/*")
                .item_text(pt::D_GROUP_PATH, "/pools/*");
            let mut route = Reply::new();
            route1::write_route(
                &mut route,
                &p::RouteRec {
                    route: ROUTE_ID,
                    methods: METHOD_POST,
                    flags: 0,
                    auth: 0,
                },
                ROUTE_PATH,
                &p::RouteAdmissionRec {
                    route: ROUTE_ID,
                    scope: p::SCOPE_NONE,
                    money: p::MONEY_NONE,
                    callers: p::CALLERS_SHARED,
                },
                "",
                p::CALLER_PUBLIC,
                Has {
                    upstream: true,
                    ..Has::default()
                },
            )
            .expect("fixture declares one public route");
            for rec in Records::new(route.as_bytes()) {
                let rec = rec.expect("encoded route record");
                d.item(rec.tag, rec.body);
            }
        }
    }

    fn emit_response(
        out: &mut Out<'_>,
        status: u32,
        headers: &[(String, Vec<u8>)],
        attempted: &[String],
        body: &[u8],
    ) -> Result<(), Fail> {
        out.put_pod(pt::RESPOND, &p::Respond { status, flags: 0 })?;
        let joined = attempted.join(",");
        out.put_pair(g::PAIR, "x-test-attempts", joined.as_bytes())?;
        for (name, value) in headers {
            out.put_pair(g::PAIR, name, value)?;
        }
        if !body.is_empty() {
            out.put(pt::BODY, body)?;
        }
        out.put(pt::END, b"")?;
        Ok(())
    }

    fn refusal_from_core(bytes: &[u8]) -> (u32, String) {
        for rec in Records::new(bytes).flatten() {
            if rec.tag == pt::REFUSAL {
                if let Ok((refusal, text)) = rec.pod_tail::<p::RefusalRec>() {
                    return (refusal.status, String::from_utf8_lossy(text).into_owned());
                }
            }
        }
        panic!("P_EXHAUSTED must carry a valid core REFUSAL record");
    }

    fn header_str<'a>(req: &PlaneReq<'a>, name: &str) -> Option<&'a str> {
        req.headers
            .get()
            .iter()
            .find(|pair| pair.name.get().eq_ignore_ascii_case(name))
            .and_then(|pair| std::str::from_utf8(pair.value.get()).ok())
            .filter(|v| !v.is_empty())
    }

    fn classify_retryable(s: &mut PlaneSession, out: &mut Out<'_>) -> Result<(), Fail> {
        let class = match s.cur_status {
            429 => p::FC_RATE_LIMIT,
            408 => p::FC_TIMEOUT,
            503 | 529 => p::FC_OVERLOADED,
            _ => p::FC_SERVER,
        };
        let retry_after_s = if s.body_only_ra {
            30
        } else {
            s.cur_headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case("retry-after"))
                .and_then(|(_, v)| std::str::from_utf8(v).ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };
        if !s.no_save {
            let mut headers = std::mem::take(&mut s.cur_headers);
            let mut status = s.cur_status;
            if s.omit_replay_ra || s.rewrite_ra {
                headers.retain(|(n, _)| !n.eq_ignore_ascii_case("retry-after"));
                if s.rewrite_ra {
                    headers.push(("retry-after".to_owned(), b"99".to_vec()));
                }
                if status == 529 {
                    status = 503;
                }
            }
            s.saved = Some(SavedFailure {
                status,
                headers,
                body: std::mem::take(&mut s.cur_body),
            });
        }
        out.put_pod(
            pt::ATTEMPT,
            &p::AttemptRec {
                verdict: p::ATT_RETRY,
                class,
                retry_after_s,
            },
        )?;
        Ok(())
    }

    impl Plane for SavedFailurePlane {
        type Session = PlaneSession;

        fn request(
            &self,
            _h: &Host,
            req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<PlaneSession, Fail> {
            let target = header_str(req, TARGET_HEADER).unwrap_or("pool");
            let omit_replay_ra = header_str(req, OMIT_REPLAY_RA_HEADER).is_some();
            let rewrite_ra = header_str(req, REWRITE_RA_HEADER).is_some();
            let body_only_ra = header_str(req, BODY_ONLY_RA_HEADER).is_some();
            let wake_at = header_str(req, WAKE_AT_HEADER).is_some();
            let no_save = header_str(req, NO_SAVE_HEADER).is_some();
            let head_save = header_str(req, HEAD_SAVE_HEADER).is_some();
            out.put_pod(pt::FORWARD, &p::Forward { flags: 0, _r: 0 })?;
            out.put_fact_text(p::W_MEMBER, target)?;
            for (header, want) in [
                (PROVIDER_HEADER, p::W_PROVIDER),
                (UPSTREAM_HEADER, p::W_UPSTREAM),
            ] {
                if let Some(name) = header_str(req, header) {
                    out.put_fact_text(want, name)?;
                }
            }
            Ok(PlaneSession {
                omit_replay_ra,
                rewrite_ra,
                body_only_ra,
                wake_at,
                no_save,
                head_save,
                ..PlaneSession::default()
            })
        }

        fn upstream(
            &self,
            _h: &Host,
            s: &mut PlaneSession,
            target: &Target<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            s.attempted.push(target.member.get().to_owned());
            s.cur_status = 0;
            s.cur_headers.clear();
            s.cur_body.clear();
            out.put_pod(
                pt::UP_CARRIER,
                &p::UpCarrier {
                    carrier: p::CARRIER_DEFAULT,
                    outbound: p::OUTBOUND_NONE,
                },
            )?;
            out.put_text(g::H_METHOD, "POST")?;
            out.put_text(g::H_PATH, ROUTE_PATH)?;
            out.put_pair(g::PAIR, "content-type", b"application/json")?;
            out.put(pt::UP_BODY, b"{}")?;
            Ok(())
        }

        fn piece(
            &self,
            h: &Host,
            s: &mut PlaneSession,
            from: u32,
            exchange: u32,
            flags: u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if exchange != 0 || s.responded {
                return Ok(());
            }
            match from {
                p::FROM_UPSTREAM => {
                    if flags & p::P_HEAD != 0 {
                        s.cur_status = 0;
                        s.cur_headers.clear();
                        s.cur_body.clear();
                        for rec in Records::new(bytes.get()).flatten() {
                            if rec.tag == g::H_STATUS {
                                if let Ok(code) = rec.pod::<U32Rec>() {
                                    s.cur_status = code.value;
                                }
                            } else if rec.tag == g::PAIR {
                                if let Ok((name, value)) = rec.pair() {
                                    s.cur_headers.push((name.to_owned(), value.to_vec()));
                                }
                            }
                        }
                        if s.wake_at && matches!(s.cur_status, 408 | 429 | 500..=599) {
                            let sig = p::SignalRec { flags: 0, _r: 0 };
                            out.put_pod_tail(pt::SIGNAL, &sig, b"k")?;
                            let far = h.mono_ns().saturating_add(180_000_000_000);
                            out.put_pod(pt::WAKE_AT, &p::WakeAt { mono_ns: far })?;
                        }
                        if s.head_save && matches!(s.cur_status, 408 | 429 | 500..=599) {
                            return classify_retryable(s, out);
                        }
                    }
                    if flags & p::P_BODY != 0 && !bytes.get().is_empty() {
                        s.cur_body.extend_from_slice(bytes.get());
                    }
                    if flags & p::P_ERROR != 0 {
                        if matches!(s.cur_status, 408 | 429 | 500..=599) {
                            return classify_retryable(s, out);
                        }
                        return Ok(());
                    }
                    if flags & p::P_END != 0 {
                        if matches!(s.cur_status, 408 | 429 | 500..=599) {
                            classify_retryable(s, out)?;
                        } else {
                            s.responded = true;
                            let headers = std::mem::take(&mut s.cur_headers);
                            let body = std::mem::take(&mut s.cur_body);
                            emit_response(out, s.cur_status, &headers, &s.attempted, &body)?;
                        }
                    }
                    Ok(())
                }
                p::FROM_CORE if flags & p::P_EXHAUSTED != 0 => {
                    s.responded = true;
                    if let Some(saved) = s.saved.take() {
                        emit_response(out, saved.status, &saved.headers, &s.attempted, &saved.body)
                    } else {
                        let (status, text) = refusal_from_core(bytes.get());
                        assert!(!text.is_empty(), "core REFUSAL text must not be empty");
                        let body = concat!(
                            r#"{"type":"error","error":{"#,
                            r#""type":"overloaded_error","message":"pool unavailable"}}"#
                        );
                        let headers =
                            vec![("content-type".to_owned(), b"application/json".to_vec())];
                        emit_response(out, status, &headers, &s.attempted, body.as_bytes())
                    }
                }
                _ => Ok(()),
            }
        }

        fn end(&self, _h: &Host, _s: PlaneSession, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, SavedFailurePlane, name: "engine-fixture-saved-failure");
}

mod fixture_http {
    use busbar_plugin_sdk::fail::{failed, refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Reply, U32Rec, Writer as _};
    use busbar_plugin_sdk::transport::{
        self as tp, tag as tt, ConnInfo, StreamBody, StreamFlow, StreamHead, WireEnd, WirePart,
    };
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;

    pub(super) struct TestHttpTransport;

    #[derive(Default)]
    pub(super) struct TestHttpSession {
        opened: bool,
        head_sent: bool,
        ended: bool,
        expected_len: Option<usize>,
        body_sent: usize,
        buf: Vec<u8>,
    }

    impl Open for TestHttpTransport {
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

    fn limit_err<T>(_: T) -> Fail {
        Fail::failed(failed::F_LIMIT)
    }

    impl Transport for TestHttpTransport {
        type Session = TestHttpSession;

        fn begin(
            &self,
            _h: &Host,
            conn: &ConnInfo<'_>,
            out: &mut Out<'_>,
        ) -> Result<TestHttpSession, Fail> {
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
            .map_err(limit_err)?;
            Ok(TestHttpSession::default())
        }

        fn ingest(
            &self,
            _h: &Host,
            s: &mut TestHttpSession,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let raw = bytes.get();
            let taken = u32::try_from(raw.len()).unwrap_or(u32::MAX);
            out.put_pod(
                tt::TAKEN,
                &U32Rec {
                    value: taken,
                    _r: 0,
                },
            )
            .map_err(limit_err)?;
            if s.ended {
                return Ok(());
            }
            if raw.is_empty() {
                if s.head_sent && s.expected_len.is_none_or(|n| s.body_sent >= n) {
                    s.ended = true;
                    out.put_pod(tt::STREAM_END, &StreamFlow { stream: 1 })
                        .map_err(limit_err)?;
                }
                return Ok(());
            }
            s.buf.extend_from_slice(raw);
            if !s.head_sent {
                let Some(split) = s.buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    return Ok(());
                };
                let head_text = std::str::from_utf8(&s.buf[..split]).unwrap_or("");
                let mut lines = head_text.split("\r\n");
                let status = lines
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|code| code.parse::<u32>().ok())
                    .unwrap_or(502);
                let mut head = Reply::new();
                head.put_pod(
                    g::H_STATUS,
                    &U32Rec {
                        value: status,
                        _r: 0,
                    },
                )
                .map_err(limit_err)?;
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        let name = name.trim().to_ascii_lowercase();
                        let trimmed = value.trim();
                        if name == "content-length" {
                            s.expected_len = trimmed.parse::<usize>().ok();
                        }
                        if !name.is_empty() {
                            head.put_pair(g::PAIR, &name, trimmed.as_bytes())
                                .map_err(limit_err)?;
                        }
                    }
                }
                out.put_pod_tail(
                    tt::STREAM_HEAD,
                    &StreamHead {
                        stream: 1,
                        flags: 0,
                        _r: 0,
                    },
                    head.as_bytes(),
                )
                .map_err(limit_err)?;
                s.head_sent = true;
                let rest = s.buf.split_off(split + 4);
                s.buf.clear();
                if !rest.is_empty() {
                    s.body_sent += rest.len();
                    out.put_pod_tail(
                        tt::STREAM_BODY,
                        &StreamBody {
                            stream: 1,
                            flags: 0,
                            _r: 0,
                        },
                        &rest,
                    )
                    .map_err(limit_err)?;
                }
            } else {
                let chunk = std::mem::take(&mut s.buf);
                if !chunk.is_empty() {
                    s.body_sent += chunk.len();
                    out.put_pod_tail(
                        tt::STREAM_BODY,
                        &StreamBody {
                            stream: 1,
                            flags: 0,
                            _r: 0,
                        },
                        &chunk,
                    )
                    .map_err(limit_err)?;
                }
            }
            if s.head_sent && s.expected_len.is_some_and(|n| s.body_sent >= n) {
                s.ended = true;
                out.put_pod(tt::STREAM_END, &StreamFlow { stream: 1 })
                    .map_err(limit_err)?;
            }
            Ok(())
        }

        fn emit(
            &self,
            _h: &Host,
            s: &mut TestHttpSession,
            stream: u64,
            pieces: u32,
            _arg: u32,
            _credit: u64,
            parts: Slice<'_, Bytes<'_>>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let mut idx = 0usize;
            if pieces & tp::E_HEAD != 0 && stream == 0 && !s.opened {
                s.opened = true;
                out.put_pod(tt::STREAM_OPENED, &StreamFlow { stream: 1 })
                    .map_err(limit_err)?;
                let req = b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
                out.put_pod_tail(
                    tt::WIRE_PART,
                    &WirePart {
                        stream: 1,
                        class: tp::WIRE_CONTROL,
                        _r: 0,
                    },
                    req,
                )
                .map_err(limit_err)?;
                idx += 1;
            }
            if pieces & tp::E_BODY != 0 {
                if let Some(body) = parts.get().get(idx).map(|b| b.get()) {
                    if !body.is_empty() {
                        out.put_pod_tail(
                            tt::WIRE_PART,
                            &WirePart {
                                stream: 1,
                                class: tp::WIRE_PAYLOAD,
                                _r: 0,
                            },
                            body,
                        )
                        .map_err(limit_err)?;
                    }
                }
            }
            if pieces & tp::E_END != 0 {
                out.put_pod(
                    tt::WIRE_END,
                    &WireEnd {
                        stream: 1,
                        how: tp::END_FLUSH,
                        arg: 0,
                    },
                )
                .map_err(limit_err)?;
            }
            Ok(())
        }

        fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            match role {
                tp::ROLE_CLIENT => out.put_text(tt::ALPN, "http/1.1").map_err(limit_err),
                tp::ROLE_SERVER => Ok(()),
                _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
            }
        }
    }

    busbar_plugin_sdk::plugin!(
        Transport,
        TestHttpTransport,
        name: "engine-fixture-http-client"
    );
}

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
        if pieces & tp::E_HEAD != 0 {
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
        if pieces & tp::E_BODY != 0 {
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

enum UpstreamBehavior {
    Whole(Vec<u8>),
    /// Writes head + partial body advertising a larger `Content-Length`, then holds socket open.
    StallBody(Vec<u8>),
    /// Writes head + partial body advertising a larger `Content-Length`, then closes immediately.
    TruncateEof(Vec<u8>),
    /// Writes head immediately, waits `delay`, then writes body and closes.
    DelayedBody {
        head: Vec<u8>,
        delay: Duration,
        body: Vec<u8>,
    },
}

struct MockUpstream {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn format_head(status: u16, headers: &[(&str, &str)], content_length: usize) -> Vec<u8> {
    let mut raw = format!("HTTP/1.1 {status} Status\r\n");
    for (name, value) in headers {
        raw.push_str(name);
        raw.push_str(": ");
        raw.push_str(value);
        raw.push_str("\r\n");
    }
    raw.push_str(&format!("Content-Length: {content_length}\r\n\r\n"));
    raw.into_bytes()
}

impl MockUpstream {
    fn start(status: u16, headers: &[(&str, &str)], body: &str) -> Self {
        let mut raw = format_head(status, headers, body.len());
        raw.extend_from_slice(body.as_bytes());
        Self::start_behavior(UpstreamBehavior::Whole(raw))
    }

    fn start_stalled(status: u16, headers: &[(&str, &str)], partial: &str) -> Self {
        let mut raw = format_head(status, headers, partial.len() + 64);
        raw.extend_from_slice(partial.as_bytes());
        Self::start_behavior(UpstreamBehavior::StallBody(raw))
    }

    fn start_truncated_eof(status: u16, headers: &[(&str, &str)], partial: &str) -> Self {
        let mut raw = format_head(status, headers, partial.len() + 64);
        raw.extend_from_slice(partial.as_bytes());
        Self::start_behavior(UpstreamBehavior::TruncateEof(raw))
    }

    fn start_delayed_body(
        status: u16,
        headers: &[(&str, &str)],
        delay: Duration,
        body: &str,
    ) -> Self {
        let head = format_head(status, headers, body.len());
        Self::start_behavior(UpstreamBehavior::DelayedBody {
            head,
            delay,
            body: body.as_bytes().to_vec(),
        })
    }

    fn start_behavior(behavior: UpstreamBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("local addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_bg = Arc::clone(&hits);
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        hits_bg.fetch_add(1, Ordering::AcqRel);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut req_buf = [0u8; 1024];
                        let mut filled = 0usize;
                        while filled < req_buf.len() {
                            match stream.read(&mut req_buf[filled..]) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    filled += n;
                                    if req_buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                            }
                        }
                        match &behavior {
                            UpstreamBehavior::Whole(resp) | UpstreamBehavior::TruncateEof(resp) => {
                                let _ = stream.write_all(resp);
                                let _ = stream.flush();
                                let _ = stream.shutdown(Shutdown::Both);
                            }
                            UpstreamBehavior::StallBody(partial) => {
                                let _ = stream.write_all(partial);
                                let _ = stream.flush();
                                while !stop_bg.load(Ordering::Acquire) {
                                    std::thread::sleep(Duration::from_millis(20));
                                }
                                let _ = stream.shutdown(Shutdown::Both);
                            }
                            UpstreamBehavior::DelayedBody { head, delay, body } => {
                                let _ = stream.write_all(head);
                                let _ = stream.flush();
                                std::thread::sleep(*delay);
                                let _ = stream.write_all(body);
                                let _ = stream.flush();
                                let _ = stream.shutdown(Shutdown::Both);
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Acquire)
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn loopback_member(name: &str, port: u16) -> Member {
    Member {
        name: name.to_owned(),
        provider: "test".to_owned(),
        protocol: "http".to_owned(),
        upstream: name.to_owned(),
        scheme: "http".to_owned(),
        host: "127.0.0.1".to_owned(),
        port,
        authority: format!("127.0.0.1:{port}"),
        accepts_plaintext: true,
        private_reach: true,
        ..Member::default()
    }
}

fn refused_plaintext_member(name: &str) -> Member {
    Member {
        name: name.to_owned(),
        provider: "test".to_owned(),
        protocol: "http".to_owned(),
        upstream: name.to_owned(),
        scheme: "http".to_owned(),
        host: "upstream.invalid".to_owned(),
        port: 80,
        authority: "upstream.invalid".to_owned(),
        accepts_plaintext: false,
        private_reach: false,
        ..Member::default()
    }
}

fn build_serving(members: Vec<Member>, sets: Vec<Set>, legacy: bool) -> Serving {
    let plane_img = admit(
        Linked {
            alias: "engine-fixture-saved-failure",
            plugin: &fixture_plane::PLUGIN,
        },
        0,
    )
    .expect("plane fixture admitted");
    let plane = HostPlane::open(&plane_img, "test-plane", b"{}", None, Accept::default())
        .expect("plane opens");

    let tp_img = admit(
        Linked {
            alias: "engine-fixture-http-client",
            plugin: &fixture_http::PLUGIN,
        },
        0,
    )
    .expect("transport fixture admitted");
    let transport = Arc::new(HostTransport::open(&tp_img, "test-http").expect("transport opens"));

    let snapshot = Snapshot {
        term: ROOT_TERM.to_owned(),
        legacy,
        routes: vec![Route {
            id: ROUTE_ID,
            methods: METHOD_POST,
            caller: p::CALLER_PUBLIC,
            scope: p::SCOPE_NONE,
            pattern: ROUTE_PATH.to_owned(),
            ..Route::default()
        }],
        members,
        sets,
        ..Snapshot::default()
    };
    Serving::new(snapshot, plane, transport)
}

fn make_set(name: &str, members: Vec<usize>) -> Set {
    let weights = vec![1; members.len()];
    let capacities = vec![Vec::new(); members.len()];
    Set {
        name: name.to_owned(),
        members,
        weights,
        capacities,
        labels: Vec::new(),
        strategy: None,
        fallback: None,
        explicit_weights: false,
        breaker: busbar_config::BREAKER,
        failover: busbar_config::FAILOVER,
        caller: None,
        hedge: None,
        hooks: Vec::new(),
    }
}

fn build_node(serving: Serving) -> Node {
    let binding = busbar_config::Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![("allowed_pools".to_owned(), vec!["*".to_owned()])],
        group: None,
        admin_scope: None,
    };
    Node::new(vec![serving]).granting(&[binding])
}

fn send_on_node(node: &Node, target: &str, extra_headers: &[(&str, &str)]) -> Capture {
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "POST").expect("method fits");
    head.put_text(g::H_PATH, ROUTE_PATH).expect("path fits");
    head.put_pair(g::PAIR, TARGET_HEADER, target.as_bytes())
        .expect("target header fits");
    for (name, value) in extra_headers {
        head.put_pair(g::PAIR, name, value.as_bytes())
            .expect("extra header fits");
    }
    let req = Request {
        head: head.as_bytes().to_vec(),
        body: b"{}".to_vec(),
        ..Request::default()
    };
    let mut cap = Capture::default();
    busbar_host::carriers::complete(node.serve(&req, &mut cap)).expect("runtime");
    cap
}

fn serve_request(serving: Serving, target: &str) -> Capture {
    let node = build_node(serving);
    send_on_node(&node, target, &[])
}

#[test]
fn single_upstream_429_preserves_status_body_and_retry_after_in_one_attempt() {
    let body = r#"{"type":"error","error":{"type":"rate_limit_error","message":"rate limited"}}"#;
    for legacy in [true, false] {
        let up = MockUpstream::start(
            429,
            &[("content-type", "application/json"), ("retry-after", "42")],
            body,
        );
        let serving = build_serving(
            vec![loopback_member("primary", up.port)],
            vec![make_set("pool", vec![0])],
            legacy,
        );
        let out = serve_request(serving, "pool");
        assert_eq!(out.status, 429, "legacy={legacy}: must preserve 429");
        assert_eq!(
            String::from_utf8_lossy(&out.body),
            body,
            "legacy={legacy}: must preserve provider body"
        );
        assert_eq!(
            out.values("retry-after"),
            vec!["42"],
            "legacy={legacy}: must preserve upstream Retry-After: 42"
        );
        assert_eq!(out.values("x-test-attempts"), vec!["primary"]);
        assert_eq!(up.hits(), 1, "legacy={legacy}: must attempt once");
    }

    // Also cover direct single-member walks (Walk::Member, no pool) under legacy=true.
    let up = MockUpstream::start(
        429,
        &[("content-type", "application/json"), ("retry-after", "42")],
        body,
    );
    let serving = build_serving(vec![loopback_member("primary", up.port)], vec![], true);
    let out = serve_request(serving, "primary");
    assert_eq!(out.status, 429, "Walk::Member must preserve 429");
    assert_eq!(String::from_utf8_lossy(&out.body), body);
    assert_eq!(out.values("retry-after"), vec!["42"]);
    assert_eq!(up.hits(), 1);
}

#[test]
fn single_upstream_500_preserves_status_and_body_without_injected_retry_after() {
    let body = r#"{"type":"error","error":{"type":"api_error","message":"upstream boom"}}"#;
    for legacy in [true, false] {
        let up = MockUpstream::start(500, &[("content-type", "application/json")], body);
        let serving = build_serving(
            vec![loopback_member("primary", up.port)],
            vec![make_set("pool", vec![0])],
            legacy,
        );
        let out = serve_request(serving, "pool");
        assert_eq!(out.status, 500, "legacy={legacy}: must preserve 500");
        assert_eq!(
            String::from_utf8_lossy(&out.body),
            body,
            "legacy={legacy}: must preserve provider body"
        );
        assert!(
            out.values("retry-after").is_empty(),
            "legacy={legacy}: must not inject Retry-After onto upstream 500, got {:?}",
            out.values("retry-after")
        );
        assert_eq!(up.hits(), 1);
    }
}

#[test]
fn single_upstream_529_and_503_preserve_status_body_and_retry_after() {
    let body_529 = r#"{"type":"error","error":{"type":"overloaded_error","message":"529"}}"#;
    let up_529 = MockUpstream::start(
        529,
        &[("content-type", "application/json"), ("retry-after", "17")],
        body_529,
    );
    let serving = build_serving(
        vec![loopback_member("primary", up_529.port)],
        vec![make_set("pool", vec![0])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 529);
    assert_eq!(String::from_utf8_lossy(&out.body), body_529);
    assert_eq!(out.values("retry-after"), vec!["17"]);
    assert_eq!(up_529.hits(), 1);

    let body_503 = r#"{"type":"error","error":{"type":"service_unavailable","message":"503"}}"#;
    let up_503 = MockUpstream::start(
        503,
        &[("content-type", "application/json"), ("retry-after", "23")],
        body_503,
    );
    let serving = build_serving(
        vec![loopback_member("primary", up_503.port)],
        vec![make_set("pool", vec![0])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 503);
    assert_eq!(String::from_utf8_lossy(&out.body), body_503);
    assert_eq!(out.values("retry-after"), vec!["23"]);
    assert_eq!(up_503.hits(), 1);

    // Even if a provider 503 body mentions Busbar's core refusal text, no Retry-After is invented
    // for either legacy or section walks.
    let body_503_tricky = concat!(
        r#"{"type":"error","error":{"type":"service_unavailable","#,
        r#""message":"no upstream is available for this request"}}"#
    );
    for legacy in [true, false] {
        let up_503_no_ra = MockUpstream::start(
            503,
            &[("content-type", "application/json")],
            body_503_tricky,
        );
        let serving = build_serving(
            vec![loopback_member("primary", up_503_no_ra.port)],
            vec![make_set("pool", vec![0])],
            legacy,
        );
        let out = serve_request(serving, "pool");
        assert_eq!(out.status, 503);
        assert_eq!(String::from_utf8_lossy(&out.body), body_503_tricky);
        assert!(
            out.values("retry-after").is_empty(),
            "legacy={legacy}: must not inject Retry-After onto upstream 503 without one"
        );
        assert_eq!(up_503_no_ra.hits(), 1);
    }

    // A plane that classifies and saves a headerless provider 503 on P_HEAD must still replay 503
    // without an invented Retry-After.
    let up_head_save = MockUpstream::start(503, &[("content-type", "application/json")], body_503);
    let node = build_node(build_serving(
        vec![loopback_member("primary", up_head_save.port)],
        vec![make_set("pool", vec![0])],
        true,
    ));
    let out = send_on_node(&node, "pool", &[(HEAD_SAVE_HEADER, "1")]);
    assert_eq!(out.status, 503);
    assert!(
        out.values("retry-after").is_empty(),
        "P_HEAD-saving plane replaying headerless 503 must not receive synthetic Retry-After"
    );
}

#[test]
fn multi_member_failover_primary_429_to_backup_200() {
    let err_body =
        r#"{"type":"error","error":{"type":"rate_limit_error","message":"primary limited"}}"#;
    let ok_body = r#"{"id":"msg_1","from":"backup"}"#;
    let primary = MockUpstream::start(
        429,
        &[("content-type", "application/json"), ("retry-after", "42")],
        err_body,
    );
    let backup = MockUpstream::start(200, &[("content-type", "application/json")], ok_body);
    let serving = build_serving(
        vec![
            loopback_member("primary", primary.port),
            loopback_member("backup", backup.port),
        ],
        vec![make_set("pool", vec![0, 1])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 200);
    assert_eq!(String::from_utf8_lossy(&out.body), ok_body);
    assert!(out.values("retry-after").is_empty());
    assert_eq!(out.values("x-test-attempts"), vec!["primary,backup"]);
    assert_eq!(primary.hits(), 1);
    assert_eq!(backup.hits(), 1);
}

#[test]
fn multi_member_all_429_and_529_exhausted_preserves_provider_error_and_retry_after() {
    let body_primary =
        r#"{"type":"error","error":{"type":"rate_limit_error","message":"primary 429"}}"#;
    let body_backup =
        r#"{"type":"error","error":{"type":"overloaded_error","message":"backup 529"}}"#;
    let primary = MockUpstream::start(
        429,
        &[("content-type", "application/json"), ("retry-after", "10")],
        body_primary,
    );
    let backup = MockUpstream::start(
        529,
        &[("content-type", "application/json"), ("retry-after", "25")],
        body_backup,
    );
    let serving = build_serving(
        vec![
            loopback_member("primary", primary.port),
            loopback_member("backup", backup.port),
        ],
        vec![make_set("pool", vec![0, 1])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 529);
    assert_eq!(String::from_utf8_lossy(&out.body), body_backup);
    assert_eq!(out.values("retry-after"), vec!["25"]);
    assert_eq!(out.values("x-test-attempts"), vec!["primary,backup"]);
    assert_eq!(primary.hits(), 1);
    assert_eq!(backup.hits(), 1);
}

#[test]
fn multi_member_primary_429_backup_503_before_dial_replays_primary_without_stamp_overwrite() {
    let body_primary =
        r#"{"type":"error","error":{"type":"rate_limit_error","message":"primary 429"}}"#;
    let primary = MockUpstream::start(
        429,
        &[("content-type", "application/json"), ("retry-after", "42")],
        body_primary,
    );
    let serving = build_serving(
        vec![
            loopback_member("primary", primary.port),
            refused_plaintext_member("backup"),
        ],
        vec![make_set("pool", vec![0, 1])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 429);
    assert_eq!(String::from_utf8_lossy(&out.body), body_primary);
    assert_eq!(out.values("retry-after"), vec!["42"]);
    assert_eq!(
        out.values("x-test-attempts"),
        vec!["primary,backup"],
        "backup member must be attempted after primary 429 before exhausting"
    );
    assert_eq!(primary.hits(), 1);
}

#[test]
fn busbar_genuine_shedding_keeps_synthetic_503_with_retry_after() {
    // Case A: all members benched/unhealthy before any dial (!any_eligible).
    let up = MockUpstream::start(
        200,
        &[("content-type", "application/json")],
        r#"{"ok":true}"#,
    );
    let serving = build_serving(
        vec![loopback_member("primary", up.port)],
        vec![make_set("pool", vec![0])],
        true,
    );
    serving.lanes[0].unhealthy.store(true, Ordering::Release);
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 503);
    assert_eq!(out.values("retry-after"), vec!["1"]);
    assert_eq!(up.hits(), 0);

    // Case B: single member fails before upstream responds with synthetic 503.
    let serving = build_serving(
        vec![refused_plaintext_member("primary")],
        vec![make_set("pool", vec![0])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 503);
    assert_eq!(out.values("retry-after"), vec!["1"]);
}

#[test]
fn cross_dialect_translated_error_preserves_attempt_retry_after() {
    // Mirrors pinned models-plane cross-dialect translation where AttemptRec carries retry_after_s
    // while the reshaped SavedFailure omits the Retry-After header (and maps 529 -> 503).
    let body_429 = r#"{"error":{"message":"Slow down.","type":"rate_limit_error"}}"#;
    let up_429 = MockUpstream::start(
        429,
        &[("content-type", "application/json"), ("retry-after", "42")],
        body_429,
    );
    let node = build_node(build_serving(
        vec![loopback_member("primary", up_429.port)],
        vec![make_set("pool", vec![0])],
        true,
    ));
    let out = send_on_node(&node, "pool", &[(OMIT_REPLAY_RA_HEADER, "1")]);
    assert_eq!(out.status, 429);
    assert_eq!(String::from_utf8_lossy(&out.body), body_429);
    assert_eq!(
        out.values("retry-after"),
        vec!["42"],
        "cross-dialect 429 must preserve provider numeric Retry-After"
    );

    // Zero delta-seconds must be preserved verbatim (not confused with absence).
    let up_429_zero = MockUpstream::start(
        429,
        &[("content-type", "application/json"), ("retry-after", "0")],
        body_429,
    );
    let node = build_node(build_serving(
        vec![loopback_member("primary", up_429_zero.port)],
        vec![make_set("pool", vec![0])],
        true,
    ));
    let out = send_on_node(&node, "pool", &[(OMIT_REPLAY_RA_HEADER, "1")]);
    assert_eq!(out.status, 429);
    assert_eq!(
        out.values("retry-after"),
        vec!["0"],
        "cross-dialect 429 must preserve Retry-After: 0"
    );

    // HTTP-date Retry-After must be preserved verbatim even if the plane rewrote it to seconds.
    let http_date = "Wed, 21 Oct 2026 07:28:00 GMT";
    for mode in [OMIT_REPLAY_RA_HEADER, REWRITE_RA_HEADER] {
        let up_429_date = MockUpstream::start(
            429,
            &[
                ("content-type", "application/json"),
                ("retry-after", http_date),
            ],
            body_429,
        );
        let node = build_node(build_serving(
            vec![loopback_member("primary", up_429_date.port)],
            vec![make_set("pool", vec![0])],
            true,
        ));
        let out = send_on_node(&node, "pool", &[(mode, "1")]);
        assert_eq!(out.status, 429);
        assert_eq!(
            out.values("retry-after"),
            vec![http_date],
            "mode={mode}: cross-dialect 429 must preserve exact HTTP-date Retry-After"
        );
    }

    // Body-only retry_after_s metadata must still bench the breaker without manufacturing a wire header.
    let up_body_ra = MockUpstream::start(429, &[("content-type", "application/json")], body_429);
    let node = build_node(build_serving(
        vec![loopback_member("primary", up_body_ra.port)],
        vec![make_set("pool", vec![0])],
        true,
    ));
    let out = send_on_node(&node, "pool", &[(BODY_ONLY_RA_HEADER, "1")]);
    assert_eq!(out.status, 429);
    assert!(
        out.values("retry-after").is_empty(),
        "body-only retry_after_s must not manufacture a wire Retry-After header, got {:?}",
        out.values("retry-after")
    );
    let st = node.servings()[0].lane_status(0, None, None);
    assert!(
        !st.usable && st.cooldown_s >= 25 && st.cooldown_s <= 35,
        "body-only retry_after_s must still bench lane for ~30s, got {st:?}"
    );

    let body_529 = r#"{"error":{"message":"Overloaded.","type":"overloaded_error"}}"#;
    let up_529 = MockUpstream::start(
        529,
        &[("content-type", "application/json"), ("retry-after", "17")],
        body_529,
    );
    let node = build_node(build_serving(
        vec![loopback_member("primary", up_529.port)],
        vec![make_set("pool", vec![0])],
        true,
    ));
    let out = send_on_node(&node, "pool", &[(OMIT_REPLAY_RA_HEADER, "1")]);
    assert_eq!(out.status, 503, "cross-dialect 529 maps to 503");
    assert_eq!(
        out.values("retry-after"),
        vec!["17"],
        "cross-dialect 529->503 must preserve provider Retry-After: 17"
    );

    let body_500 = r#"{"error":{"message":"Internal.","type":"api_error"}}"#;
    let up_500 = MockUpstream::start(500, &[("content-type", "application/json")], body_500);
    let node = build_node(build_serving(
        vec![loopback_member("primary", up_500.port)],
        vec![make_set("pool", vec![0])],
        true,
    ));
    let out = send_on_node(&node, "pool", &[(OMIT_REPLAY_RA_HEADER, "1")]);
    assert_eq!(out.status, 500);
    assert!(
        out.values("retry-after").is_empty(),
        "cross-dialect 500 without Retry-After must not inject one"
    );
}

#[test]
fn stalled_429_and_529_under_default_deadline_ordering_settle_error_and_preserve_retry_after() {
    // Default ordering has failover.timeout_secs < upstream head_timeout (120s < 300s);
    // scale failover to 2s with default 300s head_timeout to prove P_ERROR settles before walk timeout.
    for (status, ra) in [(429u16, "42"), (529u16, "17")] {
        let up = MockUpstream::start_stalled(
            status,
            &[("content-type", "application/json"), ("retry-after", ra)],
            r#"{"partial":"#,
        );
        let mut set = make_set("pool", vec![0]);
        set.failover = (4, 2);
        let node = build_node(build_serving(
            vec![loopback_member("primary", up.port)],
            vec![set],
            true,
        ));
        let out = send_on_node(&node, "pool", &[]);
        assert_eq!(
            out.status, status,
            "stalled {status} must settle P_ERROR before walk timeout and replay {status}"
        );
        assert_eq!(out.values("retry-after"), vec![ra]);
        let st = node.servings()[0].lane_status(0, None, None);
        let want: u64 = ra.parse().expect("numeric ra");
        assert!(
            !st.usable && st.cooldown_s >= want.saturating_sub(5),
            "stalled {status} must still bench lane with provider Retry-After floor, got {st:?}"
        );
    }

    // A plane that schedules a far-future WAKE_AT on 429 P_HEAD must still settle P_ERROR before
    // the outer pool deadline drops the attempt.
    let up = MockUpstream::start_stalled(
        429,
        &[("content-type", "application/json"), ("retry-after", "42")],
        r#"{"partial":"#,
    );
    let mut set = make_set("pool", vec![0]);
    set.failover = (4, 2);
    let node = build_node(build_serving(
        vec![loopback_member("primary", up.port)],
        vec![set],
        true,
    ));
    let out = send_on_node(&node, "pool", &[(WAKE_AT_HEADER, "1")]);
    assert_eq!(
        out.status, 429,
        "stalled 429 with far-future WAKE_AT must still settle P_ERROR and replay 429"
    );
    assert_eq!(out.values("retry-after"), vec!["42"]);
    let st = node.servings()[0].lane_status(0, None, None);
    assert!(
        !st.usable && st.cooldown_s >= 37,
        "stalled 429 with WAKE_AT must still bench lane, got {st:?}"
    );
}

#[test]
fn stalled_429_error_body_times_out_and_fails_over_while_slow_200_is_spared() {
    let ok_body = r#"{"id":"msg_ok","from":"backup"}"#;
    // Default ordering (failover 2s < default 300s head_timeout): both 429 and 529 settle and fail over.
    for (status, ra) in [(429u16, "42"), (529u16, "17")] {
        let primary = MockUpstream::start_stalled(
            status,
            &[("content-type", "application/json"), ("retry-after", ra)],
            r#"{"partial":"#,
        );
        let backup = MockUpstream::start(200, &[("content-type", "application/json")], ok_body);
        let mut set = make_set("pool", vec![0, 1]);
        set.failover = (4, 2);
        let node = build_node(build_serving(
            vec![
                loopback_member("primary", primary.port),
                loopback_member("backup", backup.port),
            ],
            vec![set],
            true,
        ));
        let out = send_on_node(&node, "pool", &[]);
        assert_eq!(
            out.status, 200,
            "stalled {status} body must time out before walk deadline and fail over to backup"
        );
        assert_eq!(String::from_utf8_lossy(&out.body), ok_body);
        assert_eq!(primary.hits(), 1);
        assert_eq!(backup.hits(), 1);
    }

    // A healthy 200 response whose body arrives after failover.timeout_secs must still succeed.
    let slow_body = r#"{"slow":"healthy-stream"}"#;
    let slow_ok = MockUpstream::start_delayed_body(
        200,
        &[("content-type", "application/json")],
        Duration::from_millis(1200),
        slow_body,
    );
    let mut slow_set = make_set("pool", vec![0]);
    slow_set.failover = (4, 1);
    let node = build_node(build_serving(
        vec![loopback_member("primary", slow_ok.port)],
        vec![slow_set],
        true,
    ))
    .upstream_timeout(Duration::from_secs(5));
    let out = send_on_node(&node, "pool", &[]);
    assert_eq!(
        out.status, 200,
        "healthy 200 body arriving after failover timeout must be spared"
    );
    assert_eq!(String::from_utf8_lossy(&out.body), slow_body);
}

#[test]
fn interrupted_429_body_eof_propagates_retry_and_fails_over_or_replays() {
    let ok_body = r#"{"id":"msg_ok","from":"backup"}"#;
    let primary = MockUpstream::start_truncated_eof(
        429,
        &[("content-type", "application/json"), ("retry-after", "42")],
        r#"{"partial":"#,
    );
    let backup = MockUpstream::start(200, &[("content-type", "application/json")], ok_body);
    let serving = build_serving(
        vec![
            loopback_member("primary", primary.port),
            loopback_member("backup", backup.port),
        ],
        vec![make_set("pool", vec![0, 1])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(
        out.status, 200,
        "premature EOF after 429 head must propagate ATT_RETRY and fail over to backup"
    );
    assert_eq!(String::from_utf8_lossy(&out.body), ok_body);
    assert_eq!(primary.hits(), 1);
    assert_eq!(backup.hits(), 1);

    // Single-member premature EOF after 429 head replays saved 429 + Retry-After instead of 502.
    let single = MockUpstream::start_truncated_eof(
        429,
        &[("content-type", "application/json"), ("retry-after", "42")],
        r#"{"partial":"#,
    );
    let serving = build_serving(
        vec![loopback_member("primary", single.port)],
        vec![make_set("pool", vec![0])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 429);
    assert_eq!(out.values("retry-after"), vec!["42"]);
    assert_eq!(single.hits(), 1);
}

#[test]
fn two_member_500_does_not_dispatch_backup_and_preserves_error() {
    let err_body =
        r#"{"type":"error","error":{"type":"api_error","message":"primary internal boom"}}"#;
    let primary = MockUpstream::start(500, &[("content-type", "application/json")], err_body);
    let backup = MockUpstream::start(
        200,
        &[("content-type", "application/json")],
        r#"{"from":"backup"}"#,
    );
    let serving = build_serving(
        vec![
            loopback_member("primary", primary.port),
            loopback_member("backup", backup.port),
        ],
        vec![make_set("pool", vec![0, 1])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 500);
    assert_eq!(String::from_utf8_lossy(&out.body), err_body);
    assert!(out.values("retry-after").is_empty());
    assert_eq!(out.values("x-test-attempts"), vec!["primary"]);
    assert_eq!(primary.hits(), 1);
    assert_eq!(
        backup.hits(),
        0,
        "indeterminate HTTP 500 must not dispatch backup after primary answered"
    );
}

#[test]
fn redirect_only_and_unsaved_plane_exhaustion_preserve_synthetic_503_with_retry_after() {
    // Case A: upstream 302 redirect is never relayed (C31) and stops indeterminate as 502.
    let redir = MockUpstream::start(302, &[("location", "https://evil.example/redirect")], "");
    let serving = build_serving(
        vec![loopback_member("primary", redir.port)],
        vec![make_set("pool", vec![0])],
        true,
    );
    let out = serve_request(serving, "pool");
    assert_eq!(out.status, 502, "3xx redirect must exhaust to 502");
    assert!(out.values("location").is_empty());
    assert!(out.values("retry-after").is_empty());

    // Case B: a plane that discards provider failures and renders core's REFUSAL (ignoring any
    // extra facts) receives 503 + synthetic Retry-After: 1 on unsaved 429 (even when the provider
    // sent Retry-After: 0), 502 on unsaved indeterminate 500, and 503 on unsaved 503/529.
    for legacy in [true, false] {
        for (status, up_headers) in [
            (429u16, &[("content-type", "application/json")][..]),
            (
                429u16,
                &[("content-type", "application/json"), ("retry-after", "0")][..],
            ),
        ] {
            let err = MockUpstream::start(status, up_headers, r#"{"e":1}"#);
            let node = build_node(build_serving(
                vec![loopback_member("primary", err.port)],
                vec![make_set("pool", vec![0])],
                legacy,
            ));
            let out = send_on_node(&node, "pool", &[(NO_SAVE_HEADER, "1")]);
            assert_eq!(
                out.status, 503,
                "legacy={legacy} status={status}: unsaved exhaustion must stay 503"
            );
            assert_eq!(
                out.values("retry-after"),
                vec!["1"],
                "legacy={legacy} status={status}: unsaved refusal needs Retry-After: 1"
            );
        }

        let err_500 =
            MockUpstream::start(500, &[("content-type", "application/json")], r#"{"e":1}"#);
        let node = build_node(build_serving(
            vec![loopback_member("primary", err_500.port)],
            vec![make_set("pool", vec![0])],
            legacy,
        ));
        let out = send_on_node(&node, "pool", &[(NO_SAVE_HEADER, "1")]);
        assert_eq!(
            out.status, 502,
            "legacy={legacy}: unsaved generic 500 exhaustion must return 502"
        );

        for status in [503u16, 529u16] {
            let err = MockUpstream::start(
                status,
                &[("content-type", "application/json")],
                r#"{"e":1}"#,
            );
            let node = build_node(build_serving(
                vec![loopback_member("primary", err.port)],
                vec![make_set("pool", vec![0])],
                legacy,
            ));
            let out = send_on_node(&node, "pool", &[(NO_SAVE_HEADER, "1")]);
            assert_eq!(
                out.status, 503,
                "legacy={legacy} status={status}: unsaved 503/529 exhaustion must stay 503"
            );
        }
    }
}

#[test]
fn failover_timeout_secs_validation_rejects_zero_and_above_day_ceiling() {
    let plane = busbar_config::Plane {
        term: "decisions".into(),
        protocols: vec!["jev".into()],
        members: vec!["/models/*".into()],
        groups: Vec::new(),
        catalog: true,
        adopts: Vec::new(),
        legacy: false,
        member_keys: Vec::new(),
        strict_member_keys: false,
        upstream_name_key: None,
        trip_only: false,
        can_verify_manifest: None,
    };
    for bad in [0u64, 86_401, u64::MAX] {
        let yaml = format!(
            concat!(
                "providers:\n",
                "  p: {{protocol: jev, api_key: \"k\"}}\n",
                "decisions:\n",
                "  models:\n",
                "    a: {{provider: p}}\n",
                "  pool: {{members: [a], failover: {{timeout_secs: {}}}}}\n",
            ),
            bad
        );
        let settled = busbar_config::load::read(&yaml).expect("parses");
        let errors = settled.judge_planes(std::slice::from_ref(&plane), &[]);
        assert!(
            errors.iter().any(|e| e.contains("failover.timeout_secs")),
            "timeout_secs={bad} must be rejected by judge_planes, got {errors:?}"
        );
    }
    let ok_yaml = concat!(
        "providers:\n",
        "  p: {protocol: jev, api_key: \"k\"}\n",
        "decisions:\n",
        "  models:\n",
        "    a: {provider: p}\n",
        "  pool: {members: [a], failover: {timeout_secs: 86400}}\n",
    );
    let settled = busbar_config::load::read(ok_yaml).expect("parses");
    assert!(
        settled.judge_planes(&[plane], &[]).is_empty(),
        "timeout_secs=86400 must be accepted"
    );
}

#[test]
fn failover_timeout_secs_validation_rejects_non_integer_and_emits_busbar_3106() {
    let plane = busbar_config::Plane {
        term: "decisions".into(),
        protocols: vec!["jev".into()],
        members: vec!["/models/*".into()],
        groups: Vec::new(),
        catalog: true,
        adopts: Vec::new(),
        legacy: false,
        member_keys: Vec::new(),
        strict_member_keys: false,
        upstream_name_key: None,
        trip_only: false,
        can_verify_manifest: None,
    };
    for bad in ["-5", "\"10\"", "1.5", "true"] {
        let yaml = format!(
            concat!(
                "providers:\n",
                "  p: {{protocol: jev, api_key: \"k\"}}\n",
                "decisions:\n",
                "  models:\n",
                "    a: {{provider: p}}\n",
                "  pool: {{members: [a], failover: {{timeout_secs: {}}}}}\n",
            ),
            bad
        );
        let settled = busbar_config::load::read(&yaml).expect("parses");
        let errors = settled.judge_planes(std::slice::from_ref(&plane), &[]);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("BUSBAR-3106") && e.contains("failover.timeout_secs")),
            "timeout_secs={bad} must emit BUSBAR-3106 for failover.timeout_secs, got {errors:?}"
        );
    }
}

#[test]
fn breaker_honors_upstream_retry_after_floor_and_refunds_failed_budget() {
    let body = r#"{"type":"error","error":{"type":"rate_limit_error","message":"back off 90s"}}"#;
    let up = MockUpstream::start(
        429,
        &[("content-type", "application/json"), ("retry-after", "90")],
        body,
    );
    let mut member = loopback_member("primary", up.port);
    member.max_requests = Some(1);
    let mut set = make_set("pool", vec![0]);
    // Trip threshold 3 > 1, max_cooldown 30s < 90s: Retry-After must still bench lane for >= 90s.
    set.breaker = busbar_config::Breaker {
        max_cooldown_secs: 30,
        ..busbar_config::BREAKER
    };
    let breaker = set.breaker;
    let node = build_node(build_serving(vec![member], vec![set], true));

    let servings = node.servings();
    let serving = &servings[0];
    let older = serving.try_enter_lane(0).expect("older in-flight");

    let out1 = send_on_node(&node, "pool", &[]);
    assert_eq!(out1.status, 429);
    assert_eq!(out1.values("retry-after"), vec!["90"]);
    assert_eq!(up.hits(), 1);

    let st = serving.lane_status(0, None, None);
    assert_eq!(st.err, 1, "failed 429 must increment lane err count");
    assert!(
        !st.usable && st.cooldown_s >= 85 && st.cooldown_s <= 95,
        "provider Retry-After: 90 must bench lane for ~90s, got {st:?}"
    );
    assert!(
        serving.within_budget(0),
        "failed 429 must refund lifetime max_requests budget"
    );

    // Overlapping older in-flight success and stale active health probe must not erase the floor.
    serving.leave_lane_with(0, older, true, breaker);
    let st = serving.lane_status(0, None, None);
    assert!(
        !st.usable && st.cooldown_s >= 85 && st.cooldown_s <= 95,
        "concurrent success must not clear provider Retry-After floor, got {st:?}"
    );
    serving.set_probe(0, true);
    let st = serving.lane_status(0, None, None);
    assert!(
        !st.usable && st.cooldown_s >= 85 && st.cooldown_s <= 95,
        "stale health probe must not clear provider Retry-After floor, got {st:?}"
    );

    // Subsequent request during the provider's Retry-After window sheds 503 without dialling,
    // reporting the soonest remaining cooldown expiry in Retry-After.
    let out2 = send_on_node(&node, "pool", &[]);
    assert_eq!(out2.status, 503);
    let ra2: u64 = out2
        .values("retry-after")
        .first()
        .expect("benched 503 states Retry-After")
        .parse()
        .expect("numeric Retry-After");
    assert!(
        (85..=95).contains(&ra2),
        "benched 503 Retry-After must reflect soonest cooldown expiry, got {ra2}"
    );
    assert_eq!(
        up.hits(),
        1,
        "provider must not receive another request while Retry-After cooldown is active"
    );

    // Mixed exhaustion: member A is cooling down (~90s) while eligible member B refuses plaintext (503);
    // synthetic 503 still reports member A's soonest cooldown expiry rather than falling back to 1.
    let limited = MockUpstream::start(
        429,
        &[("content-type", "application/json"), ("retry-after", "90")],
        body,
    );
    let mut set = make_set("pool", vec![0, 1]);
    set.breaker = busbar_config::Breaker {
        max_cooldown_secs: 30,
        ..busbar_config::BREAKER
    };
    let node = build_node(build_serving(
        vec![
            loopback_member("primary", limited.port),
            refused_plaintext_member("backup"),
        ],
        vec![set],
        true,
    ));
    let _ = send_on_node(&node, "pool", &[]);
    let out3 = send_on_node(&node, "pool", &[]);
    assert_eq!(out3.status, 503);
    let ra3: u64 = out3
        .values("retry-after")
        .first()
        .expect("mixed synthetic 503 states Retry-After")
        .parse()
        .expect("numeric Retry-After");
    assert!(
        (85..=95).contains(&ra3),
        "mixed synthetic 503 Retry-After must reflect active cooldown expiry, got {ra3}"
    );
}

#[path = "upstream_error_audit_tests.rs"]
mod audit_w1;
