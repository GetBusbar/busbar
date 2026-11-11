// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression tests for streamed output guardrail pre-release holdback and
//! concurrent live session budget reservation enforcement.

use std::borrow::Cow;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use busbar_config::{Binding, Group, Limit, Member, Metric, Per, RateCard};
use busbar_host::carriers::{Exchange as _, Request, Respond};
use busbar_host::kinds::{Plane, Transport};
use busbar_host::needs::Opening;
use busbar_host::{admit, Linked};
use busbar_plugin_sdk::codes::route::METHOD_POST;
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::hook::{self, Verdict as HookVerdict};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::Accept;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as g, FactRec, Out, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport::{self as tp, tag as tt, ConnInfo, StreamFlow};
use busbar_plugin_sdk::types::{Bytes, Slice};
use busbar_plugin_sdk::vocab::route1::{self, Has};
use busbar_plugin_sdk::{Hook, Plane as PlaneTrait, Transport as TransportTrait};

use crate::audit::{Ledger, Unit};
use crate::hooks::HookRuntime;
use crate::{Chain, Node, Serving, Snapshot};

const MICROS: u64 = 1_000_000;

mod stream_http1 {
    use super::*;

    pub struct StreamHttp1;

    pub struct Sess {
        next_stream: u64,
        active: u64,
        buf: Vec<u8>,
        headed: bool,
        ended: bool,
        remaining: Option<usize>,
    }

    fn full<T>(_: T) -> Fail {
        Fail::failed(failed::F_LIMIT)
    }

    impl Open for StreamHttp1 {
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

    impl TransportTrait for StreamHttp1 {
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
            Ok(Sess {
                next_stream: 1,
                active: 0,
                buf: Vec::new(),
                headed: false,
                ended: false,
                remaining: None,
            })
        }

        fn ingest(
            &self,
            _h: &Host,
            s: &mut Sess,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let chunk = bytes.get();
            out.put_pod(
                tt::TAKEN,
                &U32Rec {
                    value: u32::try_from(chunk.len()).unwrap_or(u32::MAX),
                    _r: 0,
                },
            )
            .map_err(full)?;
            if chunk.is_empty() {
                if s.headed && !s.ended && s.remaining.is_none() {
                    s.ended = true;
                    out.put_pod(tt::STREAM_END, &StreamFlow { stream: s.active })
                        .map_err(full)?;
                }
                return Ok(());
            }
            s.buf.extend_from_slice(chunk);
            if !s.headed {
                if let Some(pos) = s.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head_txt = std::str::from_utf8(&s.buf[..pos])
                        .map_err(|_| Fail::refused(refused::R_INVALID))?;
                    let mut lines = head_txt.split("\r\n");
                    let status: u32 = lines
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .and_then(|c| c.parse().ok())
                        .ok_or_else(|| Fail::refused(refused::R_INVALID))?;
                    let mut head = Reply::new();
                    head.put_pod(
                        g::H_STATUS,
                        &U32Rec {
                            value: status,
                            _r: 0,
                        },
                    )
                    .map_err(full)?;
                    let mut content_length = None;
                    for line in lines {
                        if let Some((name, val)) = line.split_once(':') {
                            let lower = name.trim().to_ascii_lowercase();
                            let trimmed = val.trim();
                            if lower == "content-length" {
                                content_length = trimmed.parse::<usize>().ok();
                            }
                            head.put_pair(g::PAIR, &lower, trimmed.as_bytes())
                                .map_err(full)?;
                        }
                    }
                    s.buf.drain(..pos + 4);
                    s.headed = true;
                    s.remaining = content_length;
                    out.put_pod_tail(
                        tt::STREAM_HEAD,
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
                                tt::STREAM_BODY,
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
                            out.put_pod(tt::STREAM_END, &StreamFlow { stream: s.active })
                                .map_err(full)?;
                        }
                    }
                    None if !s.buf.is_empty() => {
                        out.put_pod_tail(
                            tt::STREAM_BODY,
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
            s.remaining = None;
            out.put_pod(tt::STREAM_OPENED, &StreamFlow { stream: id })
                .map_err(full)?;
            let req_head = format!(
                "{method} {path} HTTP/1.1\r\nhost: {authority}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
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
            if !body.is_empty() {
                out.put_pod_tail(
                    tt::WIRE_PART,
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

    busbar_plugin_sdk::plugin!(Transport, StreamHttp1, name: "zerodefect-stream-http1");
}

mod stream_plane {
    use super::*;

    const ROUTE: u32 = 1;

    pub struct StreamPlane;

    #[derive(Default)]
    pub struct Sess {
        req_body: Vec<u8>,
    }

    impl Open for StreamPlane {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(p::REQUIRED)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "pools")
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
                "/v1/stream",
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

    impl PlaneTrait for StreamPlane {
        type Session = Sess;

        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            body: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<Sess, Fail> {
            out.put_pod(pt::FORWARD, &p::Forward { flags: 0, _r: 0 })?;
            out.put_fact_text(p::W_MEMBER, "primary")?;
            Ok(Sess {
                req_body: body.get().to_vec(),
            })
        }

        fn upstream(
            &self,
            _h: &Host,
            sess: &mut Sess,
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
            out.put_text(g::H_PATH, "/v1/stream")?;
            out.put_pair(g::PAIR, "content-type", b"application/json")?;
            if !sess.req_body.is_empty() {
                out.put(pt::UP_BODY, &sess.req_body)?;
            }
            Ok(())
        }

        fn piece(
            &self,
            _h: &Host,
            _sess: &mut Sess,
            from: u32,
            _exchange: u32,
            flags: u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if from != p::FROM_UPSTREAM {
                return Ok(());
            }
            if flags & p::P_HEAD != 0 {
                let status = Records::new(bytes.get())
                    .flatten()
                    .find(|r| r.tag == g::H_STATUS)
                    .and_then(|r| r.pod::<U32Rec>().ok())
                    .map(|s| s.value)
                    .ok_or_else(|| Fail::refused(refused::R_INVALID))?;
                out.put_pod(pt::RESPOND, &p::Respond { status, flags: 0 })?;
                out.put_pair(g::PAIR, "content-type", b"text/plain")?;
            }
            if flags & p::P_BODY != 0 && !bytes.get().is_empty() {
                out.put(pt::BODY, bytes.get())?;
                if bytes.get().starts_with(b"ASK ") {
                    out.put_fact(p::F_ASK_PENDING, 1)?;
                }
            }
            if flags & p::P_END != 0 {
                out.put(pt::END, b"")?;
            }
            Ok(())
        }

        fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, StreamPlane, name: "zerodefect-stream-plane");
}

#[derive(Clone, Debug)]
struct OutputGateCall {
    prior_tail: Vec<u8>,
    content: Vec<u8>,
    release_len: Option<u64>,
    is_final: bool,
    client_emits_at_entry: usize,
    client_bytes_at_entry: usize,
}

static CLIENT_EMITS: AtomicUsize = AtomicUsize::new(0);
static CLIENT_BYTES: AtomicUsize = AtomicUsize::new(0);
static GATE_CALLS: Mutex<Vec<OutputGateCall>> = Mutex::new(Vec::new());
static GATE_NOTIFY: Mutex<Option<mpsc::Sender<()>>> = Mutex::new(None);

mod output_guard_hook {
    use super::*;

    pub struct OutputGuardHook;

    impl Open for OutputGuardHook {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            let mut points = [0u8; 8];
            let mask = (1u32 << hook::POINT_ROUTE) | (1u32 << hook::POINT_NOTIFY);
            points[..4].copy_from_slice(&mask.to_le_bytes());
            d.schema(r#"{"type":"object"}"#);
            d.methods(hook::M_ON);
            d.item(hook::tag::D_POINTS, &points);
        }
    }

    impl Hook for OutputGuardHook {
        fn on(
            &self,
            _h: &Host,
            _point: u32,
            view: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let (mut prior_tail, mut content): (&[u8], &[u8]) = (&[], &[]);
            let (mut release_len, mut is_final) = (None, false);
            for rec in Records::new(view.get()).flatten() {
                match rec.tag {
                    g::FACT => {
                        if let Ok(fact) = rec.pod::<FactRec>() {
                            match fact.key {
                                hook::S_RELEASE_LEN => release_len = Some(fact.value),
                                hook::S_FINAL => is_final = fact.value != 0,
                                _ => {}
                            }
                        }
                    }
                    hook::tag::PRIOR_TAIL => prior_tail = rec.body,
                    hook::tag::CONTENT => content = rec.body,
                    _ => {}
                }
            }
            let call = OutputGateCall {
                prior_tail: prior_tail.to_vec(),
                content: content.to_vec(),
                release_len,
                is_final,
                client_emits_at_entry: CLIENT_EMITS.load(Ordering::Acquire),
                client_bytes_at_entry: CLIENT_BYTES.load(Ordering::Acquire),
            };
            crate::lock_of(&GATE_CALLS).push(call);
            if let Some(tx) = crate::lock_of(&GATE_NOTIFY).as_ref() {
                let _ = tx.send(());
            }

            let mut window = Vec::with_capacity(prior_tail.len() + content.len());
            window.extend_from_slice(prior_tail);
            window.extend_from_slice(content);
            if window
                .windows(b"sk-live-secret999".len())
                .any(|w| w == b"sk-live-secret999")
            {
                out.put_pod(
                    hook::tag::VERDICT,
                    &HookVerdict {
                        verb: hook::VERB_REJECT,
                        reject_status: 403,
                    },
                )
                .map_err(Fail::from)?;
                return Ok(());
            }
            out.put_pod(
                hook::tag::VERDICT,
                &HookVerdict {
                    verb: hook::VERB_ABSTAIN,
                    reject_status: 0,
                },
            )
            .map_err(Fail::from)
        }
    }

    busbar_plugin_sdk::plugin!(Hook, OutputGuardHook, name: "zerodefect-output-guard");
}

#[derive(Default)]
struct StreamCapture {
    statuses: Vec<u16>,
    body: Vec<u8>,
}

impl Respond for StreamCapture {
    fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        CLIENT_EMITS.fetch_add(1, Ordering::AcqRel);
        let mut idx = 0;
        if pieces & tp::E_HEAD != 0 {
            if let Some(head) = parts.get(idx) {
                for rec in Records::new(head).flatten() {
                    if rec.tag == g::H_STATUS {
                        if let Ok(code) = rec.pod::<U32Rec>() {
                            self.statuses.push(u16::try_from(code.value).unwrap_or(0));
                        }
                    }
                }
            }
            idx += 1;
        }
        if pieces & tp::E_BODY != 0 {
            if let Some(chunk) = parts.get(idx) {
                CLIENT_BYTES.fetch_add(chunk.len(), Ordering::AcqRel);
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

fn build_output_gate_node(port: u16, overlap_bytes: usize) -> Node {
    let catalog =
        format!("primary_p:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:{port}\"\n");
    let cfg = format!(
        "\
config_version: 1
auth:
  chain: [anonymous]
hooks:
  out_guard:
    module: zerodefect-output-guard
    kind: gate
    stages: [output]
    prompt: ro
    output_overlap_bytes: {overlap_bytes}
    global: true
providers:
  primary_p:
    api_key: none
    insecure_transport:
      accept: [plaintext]
      reason: \"loopback holdback test\"
    allow_private: true
pools:
  models:
    m-primary:
      provider: primary_p
  primary:
    members:
      - {{ model: m-primary }}
"
    );
    let settled =
        busbar_config::load::read_with(&cfg, &catalog, "providers.yaml".into()).expect("settles");
    let tx_img = admit(
        Linked {
            alias: "zerodefect-stream-http1",
            plugin: &stream_http1::PLUGIN,
        },
        201,
    )
    .expect("admit transport");
    let transport = Arc::new(Transport::open(&tx_img, "listen").expect("open transport"));
    let plane_img = admit(
        Linked {
            alias: "zerodefect-stream-plane",
            plugin: &stream_plane::PLUGIN,
        },
        202,
    )
    .expect("admit plane");
    let plane =
        Plane::open(&plane_img, "pools", b"{}", None, Accept::default()).expect("open plane");
    let hook_img = admit(
        Linked {
            alias: "zerodefect-output-guard",
            plugin: &output_guard_hook::PLUGIN,
        },
        203,
    )
    .expect("admit hook");
    let opening = Opening::new(
        Arc::clone(&transport),
        Arc::new(settled.outbound.clone()),
        None,
    );
    let hooks = HookRuntime::open(&[hook_img], &settled, &opening, None).expect("open hooks");
    let snapshot = Snapshot::compile(&settled, None, plane.describe()).expect("compile snapshot");
    let serving = Serving::new(snapshot, plane, transport).with_hooks(Arc::new(hooks));
    let (chain, _) = Chain::open(&[], &[Member::Anonymous], None, None, &|_| 0).expect("chain");
    let node = Node::new(vec![serving]).authenticating(chain);
    node.rebind(&[Binding {
        member: "anonymous".to_owned(),
        role: "*".to_owned(),
        grants: vec![("allowed_pools".to_owned(), vec!["*".to_owned()])],
        group: None,
        admin_scope: None,
    }]);
    node
}

fn run_two_chunk_stream(
    overlap_bytes: usize,
    chunk1: &'static [u8],
    chunk2: &'static [u8],
) -> (StreamCapture, Vec<OutputGateCall>) {
    CLIENT_EMITS.store(0, Ordering::Release);
    CLIENT_BYTES.store(0, Ordering::Release);
    crate::lock_of(&GATE_CALLS).clear();
    let (step_tx, step_rx) = mpsc::channel::<()>();
    *crate::lock_of(&GATE_NOTIFY) = Some(step_tx);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let total_len = chunk1.len() + chunk2.len();
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 512];
        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut tmp).expect("read req");
            if n == 0 {
                return;
            }
            req_buf.extend_from_slice(&tmp[..n]);
        }
        let mut first =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {total_len}\r\n\r\n").into_bytes();
        first.extend_from_slice(chunk1);
        let _ = sock.write_all(&first);
        let _ = sock.flush();
        // Wait for the output gate to finish inspecting chunk 1 before sending chunk 2.
        let _ = step_rx.recv_timeout(Duration::from_secs(5));
        let _ = sock.write_all(chunk2);
        let _ = sock.flush();
    });

    let node = build_output_gate_node(port, overlap_bytes);
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "POST").expect("method");
    head.put_text(g::H_PATH, "/v1/stream").expect("path");
    let req = Request {
        head: head.as_bytes().to_vec(),
        body: Vec::new(),
        ..Request::default()
    };
    let mut cap = StreamCapture::default();
    busbar_host::carriers::complete(node.serve(&req, &mut cap)).expect("runtime");
    *crate::lock_of(&GATE_NOTIFY) = None;
    let _ = server.join();
    let calls = std::mem::take(&mut *crate::lock_of(&GATE_CALLS));
    (cap, calls)
}

#[test]
fn streamed_output_gate_holds_back_overlap_and_blocks_split_secret_before_release() {
    // 1. Secret split across chunk 1 and chunk 2 within the 32-byte overlap window:
    // neither 200 OK nor the secret prefix in chunk 1 may be emitted before chunk 2 is screened.
    let (cap, calls) = run_two_chunk_stream(32, b"prefix-sk-live-", b"secret999-tail");
    assert_eq!(calls.len(), 2, "expected two output gate calls: {calls:?}");
    assert_eq!(
        calls[0].release_len,
        Some(0),
        "chunk 1 smaller than overlap must pass S_RELEASE_LEN=0: {:?}",
        calls[0]
    );
    assert!(!calls[0].is_final);
    assert_eq!(
        calls[1].client_emits_at_entry, 0,
        "chunk 1 must not release 200 OK or secret prefix to client before chunk 2 arrives"
    );
    assert_eq!(
        cap.statuses,
        vec![403],
        "client must receive clean 403 refusal, never 200 OK"
    );
    let body_text = String::from_utf8_lossy(&cap.body);
    assert!(
        !body_text.contains("sk-live"),
        "split secret prefix leaked to client: {body_text}"
    );

    // 2. Benign multi-chunk stream larger than overlap (32 bytes):
    // chunk 1 (40 bytes) releases its leading 8 bytes and holds back the trailing 32 bytes;
    // chunk 2 (12 bytes, final) sees PRIOR_TAIL = first 8 bytes and CONTENT = 32 held + 12 new.
    let chunk1: &'static [u8] = b"AAAAAAAABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    let chunk2: &'static [u8] = b"CCCCCCCCCCCC";
    let (ok_cap, ok_calls) = run_two_chunk_stream(32, chunk1, chunk2);
    assert_eq!(ok_calls.len(), 2, "expected two gate calls: {ok_calls:?}");
    assert_eq!(ok_calls[0].release_len, Some(8));
    assert!(!ok_calls[0].is_final);
    assert_eq!(
        ok_calls[1].client_bytes_at_entry, 8,
        "first 8 bytes beyond overlap must stream before chunk 2 arrives"
    );
    assert_eq!(ok_calls[1].prior_tail, b"AAAAAAAA");
    assert_eq!(
        ok_calls[1].content,
        b"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBCCCCCCCCCCCC"
    );
    assert_eq!(ok_calls[1].release_len, Some(44));
    assert!(ok_calls[1].is_final);
    assert_eq!(ok_cap.statuses, vec![200]);
    let mut expected = chunk1.to_vec();
    expected.extend_from_slice(chunk2);
    assert_eq!(
        ok_cap.body, expected,
        "client must receive exact reassembled stream without loss or duplication"
    );

    // 3. An ask the caller must answer before the upstream goes on, far shorter than the overlap:
    // chunk 1 is screened and sent whole, and chunk 2 is a window of its own.
    let ask: &'static [u8] = b"ASK may I read the calendar of the next two weeks?";
    let (ask_cap, ask_calls) = run_two_chunk_stream(16384, ask, b"answered");
    assert_eq!(ask_calls.len(), 2, "expected two gate calls: {ask_calls:?}");
    assert_eq!(ask_calls[0].release_len, Some(ask.len() as u64));
    assert!(!ask_calls[0].is_final);
    assert_eq!(
        ask_calls[1].client_bytes_at_entry,
        ask.len(),
        "the caller must have the ask before the upstream says anything more"
    );
    assert_eq!(ask_calls[1].content, b"answered");
    assert_eq!(ask_cap.statuses, vec![200]);
    assert_eq!(ask_cap.body, [ask, b"answered"].concat());
}

#[test]
fn budget_dried_counts_concurrent_reserved_holds() {
    let group = Group {
        name: "g".into(),
        parent: None,
        limits: vec![Limit::new(Metric::Budget, 100, Some(Per::Day))],
    };
    let ledger = Ledger::new(
        vec![(
            "llm".into(),
            RateCard {
                lanes: vec![("m1".into(), vec![("input".into(), 10_000_000)])],
                fee_minor: 60,
                session_fee_minor: 0,
                invalid_fees: false,
            },
        )],
        vec![group],
    );
    // Live session 1 holds 60 minor units reserved in the ledger.
    let hold1 = ledger.admit(Some("g"), true).expect("admit session 1");
    // Concurrent live session 2 has accrued 50 minor units unsealed (60 + 50 = 110 >= 100 cap).
    let unit2 = Unit {
        instance: Cow::Borrowed("llm"),
        member: Some(Arc::from("m1")),
        group: Some("g".to_owned()),
        money: true,
        classes: vec![(Cow::Borrowed("input"), 50 * MICROS)],
        request_fees: Some(0),
        ..Unit::default()
    };
    assert!(
        ledger.budget_dried(Some("g"), &unit2),
        "budget_dried must count concurrent live sessions' reserved spend against the hard ceiling"
    );
    // Once session 1 releases its hold without spending, session 2's 50 minor units are under 100.
    drop(hold1);
    assert!(
        !ledger.budget_dried(Some("g"), &unit2),
        "releasing concurrent hold must clear its reservation from budget_dried"
    );
}

#[test]
fn hold_budget_dried_tracks_concurrent_live_sessions_without_double_counting_or_leaking() {
    let group = Group {
        name: "g".into(),
        parent: None,
        limits: vec![Limit::new(Metric::Budget, 100, Some(Per::Day))],
    };
    let ledger = Arc::new(Ledger::new(
        vec![(
            "llm".into(),
            RateCard {
                lanes: vec![("m1".into(), vec![("input".into(), 10_000_000)])],
                fee_minor: 0,
                session_fee_minor: 0,
                invalid_fees: false,
            },
        )],
        vec![group.clone()],
    ));
    let unit_with = |minor: u64| Unit {
        arrived_ms: crate::trust::now_ms(),
        instance: Cow::Borrowed("llm"),
        member: Some(Arc::from("m1")),
        group: Some("g".to_owned()),
        money: true,
        classes: vec![(Cow::Borrowed("input"), minor * MICROS)],
        request_fees: Some(0),
        ..Unit::default()
    };

    // Three concurrent live sessions with zero initial admission estimate share a 100-minor ceiling.
    let mut h1 = ledger
        .admit(Some("g"), true)
        .expect("admit s1")
        .into_owned(Arc::clone(&ledger));
    let mut h2 = ledger.admit(Some("g"), true).expect("admit s2");
    let mut h3 = ledger.admit(Some("g"), true).expect("admit s3");

    let u1 = unit_with(40);
    let u2 = unit_with(40);
    let u3 = unit_with(25);
    assert!(!h1.budget_dried(Some("g"), &u1), "40 < 100");
    assert!(!h2.budget_dried(Some("g"), &u2), "40 + 40 = 80 < 100");
    assert!(
        h3.budget_dried(Some("g"), &u3),
        "40 + 40 + 25 = 105 >= 100 must exhaust concurrent ceiling"
    );
    assert!(
        ledger.admit(Some("g"), true).is_err(),
        "new admission must be refused once live session reservations exhaust the ceiling"
    );

    // Drop s3 without sealing; seal s2's 40 and drop its hold; s1 grows to 60 (40 + 60 = 100).
    drop(h3);
    ledger.seal(u2);
    drop(h2);
    let u1_more = unit_with(60);
    assert!(
        h1.budget_dried(Some("g"), &u1_more),
        "sealed 40 + live 60 = 100 must hit ceiling"
    );
    // Drop s1 without sealing: only s2's sealed 40 remains, so 50 more is still under 100.
    drop(h1);
    assert!(
        !ledger.budget_dried(Some("g"), &unit_with(50)),
        "dropped hold must release its reservation without leaking"
    );

    // A single session whose admission estimate equals the full budget cap must not self-kill at 0
    // or double-count its own reservation against its own accrued spend.
    let exact_cap_ledger = Ledger::new(
        vec![(
            "llm".into(),
            RateCard {
                lanes: vec![("m1".into(), vec![("input".into(), 10_000_000)])],
                fee_minor: 100,
                session_fee_minor: 0,
                invalid_fees: false,
            },
        )],
        vec![group],
    );
    let mut held = exact_cap_ledger
        .admit(Some("g"), true)
        .expect("admit at exact cap");
    assert!(
        !held.budget_dried(Some("g"), &unit_with(0)),
        "own initial reservation equal to cap must not kill session at zero spend"
    );
    assert!(
        !held.budget_dried(Some("g"), &unit_with(99)),
        "own reservation must not double-count against own 99 minor spend"
    );
    assert!(
        held.budget_dried(Some("g"), &unit_with(100)),
        "100 minor spend must hit the 100 minor ceiling"
    );
}
