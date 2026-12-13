// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed calls per kind over the SDK's host side (RC3-DESIGN §1.1 `kinds.rs`). The transport kind's one session
//! type serves both roles: a listener's server session and the one client session upstream exchanges ride. The
//! SDK's `transport::Proxy` and `SessionHandle` make the calls, its `codec::transport::decode` reads every answer,
//! and its `wire::Wire` judges the output rules (L1 to L7, L9); this module turns what they give into bytes for
//! the socket and [`Event`]s for the engine. The plane kind's proxy is bound here; its answers are decoded by
//! the engine through the SDK's `codec::plane` walk. The auth kind's one call here is `verify`, read by the SDK's
//! `codec::auth` decoder into a [`Verdict`]. Core never parses HTTP: the transport frames.

use std::sync::Arc;

use busbar_errors::Refusal;
use busbar_plugin_sdk::{
    auth as a,
    export::{self as x, Proxy as ExportProxy},
    ffi::{KindCode, Status},
    hook::{self as h, Proxy as HookProxy},
    host_side::{
        codec::{
            auth::{auth_req, decode_verify_ok, VerifyRead},
            export as xcodec, hook as hcodec, secret as scodec,
            transport::{decode, Call, TransportOut},
        },
        BufQueues, CallStack, Caller, Driver, HostOut,
    },
    plane::{self as p, PlaneReq, Target},
    records::{tag as generic, Records},
    secret::{self as s, Proxy as SecretProxy},
    transport::{self as t, ConnInfo, Proxy, SessionHandle},
    types::{Bytes, Str},
    versions::{additions_of, Additions},
    wire::Wire,
};

use crate::egress::{Accept, Endpoint};
use crate::image::{Image, OUT_MAX, PLUGIN_REFUSED};
pub use crate::instance::Declined;
use crate::needs::Opening;

pub use busbar_plugin_sdk::host_side::answer::Answer;
pub use busbar_plugin_sdk::host_side::codec::auth::AuthIn;
pub use busbar_plugin_sdk::transport::{ROLE_CLIENT, ROLE_SERVER};

fn refused(msg: impl Into<String>) -> Refusal {
    Refusal::new(PLUGIN_REFUSED, msg.into())
}

fn make_caller<'a>(
    inst: &'a busbar_plugin_sdk::host_side::driver::Instance,
    kind: KindCode,
    deadline: std::time::Instant,
    stack: CallStack,
) -> Caller<'a> {
    static NEXT_CHAIN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    Caller {
        plugin: &inst.identity,
        kind,
        name: &inst.name,
        instance: inst.id,
        slot: inst.slot,
        chain: NEXT_CHAIN.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        deadline,
        stack,
        out_of_process: false,
        mono_ns: 0,
        limits: inst.limits,
    }
}

/// An opened transport instance: what a listener's sessions and the upstream dials begin on.
pub struct Transport {
    proxy: Proxy,
    /// `offer(ROLE_CLIENT)`'s default lines: added to an upstream head that lacks them.
    defaults: Vec<(Box<str>, Box<[u8]>)>,
    /// First ALPN protocol id offered on `ROLE_CLIENT`, if any.
    alpn: Option<Box<str>>,
    /// Whether this transport declared `D_MESSAGES` (framed message stream rather than HTTP body).
    messages: bool,
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transport")
            .field("name", &self.proxy.instance().name)
            .finish()
    }
}

impl Transport {
    /// `--validate`'s open of `image` as the transport named `name` (rc1's DRY_RUN check): its CHECK alone.
    pub fn check(image: &Image, name: &str) -> Result<Vec<String>, Refusal> {
        image.check::<t::Marker>(name, b"{}", Accept::default())
    }

    /// Opens `image` as the transport named `name`, with its default settings.
    pub fn open(image: &Image, name: &str) -> Result<Self, Refusal> {
        let (instance, _) = image.open::<t::Marker>(name, b"{}", None, Accept::default())?;
        let proxy = Proxy::bind(instance)
            .ok_or_else(|| refused(format!("plugin `{}` is not a transport", image.alias)))?;
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let (mut defaults, mut alpn) = (Vec::new(), None);
        if let Ok(answer) = proxy.offer(&mut buf, ROLE_CLIENT) {
            for rec in answer.records().flatten() {
                if let (generic::PAIR, Ok((name, value))) = (rec.tag, rec.pair()) {
                    defaults.push((name.into(), value.into()));
                } else if rec.tag == t::tag::ALPN && alpn.is_none() {
                    alpn = rec.text().ok().map(Into::into);
                }
            }
        }
        let messages = image.describe().is_ok_and(|items| {
            Records::new(&items)
                .flatten()
                .any(|r| r.tag == t::tag::D_MESSAGES)
        });
        Ok(Self {
            proxy,
            defaults,
            alpn,
            messages,
        })
    }

    /// Whether this transport declared `D_MESSAGES` (framed message stream).
    #[must_use]
    pub fn messages(&self) -> bool {
        self.messages
    }

    /// The `D_SCHEME` scheme names declared by a transport `image`.
    #[must_use]
    pub fn schemes(image: &Image) -> Vec<String> {
        if image.kind != KindCode::Transport {
            return Vec::new();
        }
        image.describe().map_or_else(
            |_| Vec::new(),
            |items| {
                let pairs = Records::new(&items).flatten().map(|r| (r.tag, r.body));
                busbar_plugin_sdk::host_side::codec::transport::decode_declares(pairs).map_or_else(
                    |_| Vec::new(),
                    |d| d.schemes.iter().map(|s| s.scheme.to_string()).collect(),
                )
            },
        )
    }

    /// The first ALPN id this transport offered on `ROLE_CLIENT`, if any.
    #[must_use]
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// The `D_UPGRADE_WORD` words declared by a transport `image`.
    #[must_use]
    pub fn upgrade_words(image: &Image) -> Vec<String> {
        if image.kind != KindCode::Transport {
            return Vec::new();
        }
        image.describe().map_or_else(
            |_| Vec::new(),
            |items| {
                Records::new(&items)
                    .flatten()
                    .filter(|r| r.tag == t::tag::D_UPGRADE_WORD)
                    .filter_map(|r| r.text().ok().map(str::to_owned))
                    .collect()
            },
        )
    }

    /// The `D_PROTOCOL` word declared by a transport `image`, if any.
    #[must_use]
    pub fn protocol(image: &Image) -> Option<String> {
        if image.kind != KindCode::Transport {
            return None;
        }
        let items = image.describe().ok()?;
        Records::new(&items)
            .flatten()
            .find(|r| r.tag == t::tag::D_PROTOCOL)
            .and_then(|r| r.text().ok().map(str::to_owned))
    }

    /// The client role's default lines (`accept: */*` for transport-http).
    pub fn defaults(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.defaults.iter().map(|(n, v)| (&**n, &**v))
    }

    /// The bound SDK transport proxy (for datagram/media sessions).
    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }
}

/// What one session answer told the connection, in answer order (borrowed from the answer).
pub enum Event<'a> {
    /// A stream's head: a request (server) or the answer to a dialled stream (client).
    Head {
        stream: u64,
        end: bool,
        head: Records<'a>,
    },
    Body {
        stream: u64,
        flags: u32,
        bytes: &'a [u8],
    },
    Trailers {
        stream: u64,
        pairs: Records<'a>,
    },
    End(u64),
    Reset(u64),
    /// The stream a dial (`emit` of E_HEAD on stream 0) opened.
    Opened(u64),
    /// UPGRADE: hand this connection to the transport declaring `protocol` (101 committed).
    Upgrade(&'a str),
    /// LEFTOVER: bytes read past the upgraded request's head, for the adopting transport's `begin`.
    Leftover(&'a [u8]),
}

/// What one session call means for the connection, beside the bytes it wrote and the events it gave.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flow {
    /// The input bytes the session consumed (`ingest`).
    pub taken: usize,
    /// The connection ends once its written bytes are flushed.
    pub close: bool,
    /// The far end accepts no further streams on this connection (`GOAWAY`, `connection: close`).
    pub no_new: bool,
    /// WAKE_AT: the session's `timer` is due at this monotonic time (the SDK host clock, ns).
    pub wake: Option<u64>,
    /// S_MULTIPLEX: HTTP/2 multiplexed session requiring E_CONSUMED flow-control credit.
    pub multiplex: bool,
}

/// One connection's transport session (either role). Its `Drop` cancels the session (the SDK's handle).
pub struct Session {
    handle: SessionHandle,
    wire: Wire,
    buf: HostOut,
    multiplex: bool,
}

/// What a session is begun on (the transport's `ConnInfo`): its role and CONN_* flags, the two ends (`ip:port`), what
/// TLS agreed (ALPN, SNI, the verified leaf), and for a connection adopted from an UPGRADE the request's head records
/// and the bytes read past it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Conn<'a> {
    pub role: u32,
    pub flags: u32,
    pub peer: &'a str,
    pub local: &'a str,
    pub alpn: &'a str,
    pub sni: &'a str,
    pub cert: &'a [u8],
    pub head: &'a [u8],
    pub leftover: &'a [u8],
}

impl<'a> Conn<'a> {
    /// The `ConnInfo` view `begin` is handed.
    pub fn info(&self) -> ConnInfo<'a> {
        ConnInfo {
            role: self.role,
            flags: self.flags,
            alpn: Str::new(self.alpn),
            sni: Str::new(self.sni),
            peer: Str::new(self.peer),
            local: Str::new(self.local),
            tls_peer_cert: Bytes::new(self.cert),
            leftover: Bytes::new(self.leftover),
            head: Bytes::new(self.head),
            local_fingerprint: Str::EMPTY,
            mono_ns: 0,
        }
    }
}

impl Session {
    /// `begin` for the connection `conn` describes. The bytes the session writes are appended to `out`.
    pub fn begin(
        transport: &Transport,
        conn: &Conn<'_>,
        out: &mut Vec<u8>,
        on: &mut dyn FnMut(Event<'_>),
    ) -> Result<(Self, Flow), String> {
        let conn_flags = conn.flags;
        let conn = conn.info();
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let mut wire = Wire::new();
        if conn_flags & t::CONN_UPGRADED != 0 {
            wire.adopt(1);
        }
        let (handle, answer) = transport
            .proxy
            .begin(&mut buf, &conn)
            .map_err(|e| format!("begin: {e:?}"))?;
        let Some(handle) = handle else {
            return Err(format!("begin answered status {}", answer.status.0));
        };
        let flow = absorb(answer.records(), Call::Begin, &mut wire, out, on)?;
        let multiplex = flow.multiplex;
        Ok((
            Self {
                handle,
                wire,
                buf,
                multiplex,
            },
            flow,
        ))
    }

    /// Whether the session declared `S_MULTIPLEX` (carries multiplexed byte streams).
    #[must_use]
    pub fn multiplex(&self) -> bool {
        self.multiplex
    }

    /// Hands the session the bytes read so far that it has not taken (empty = the peer closed).
    pub fn ingest(
        &mut self,
        bytes: &[u8],
        out: &mut Vec<u8>,
        on: &mut dyn FnMut(Event<'_>),
    ) -> Result<Flow, String> {
        let input = u32::try_from(bytes.len()).map_err(|_| "input over 4 GiB".to_owned())?;
        let answer = self
            .handle
            .ingest(&mut self.buf, bytes)
            .map_err(|e| format!("ingest: {e:?}"))?;
        if answer.status != Status::OK {
            return Err(format!("ingest answered status {}", answer.status.0));
        }
        let flow = absorb(
            answer.records(),
            Call::Ingest { input },
            &mut self.wire,
            out,
            on,
        )?;
        self.multiplex |= flow.multiplex;
        Ok(flow)
    }

    /// Releases HTTP/2 flow-control credit (`E_CONSUMED`) on a multiplexed session.
    pub fn consumed(&mut self, stream: u64, credit: u64, out: &mut Vec<u8>) {
        if !self.multiplex || credit == 0 {
            return;
        }
        if let Ok(a) = self
            .handle
            .emit(&mut self.buf, stream, t::E_CONSUMED, 0, credit, &[])
        {
            if a.status == Status::OK {
                let c = Call::Emit {
                    piece: t::E_CONSUMED,
                    stream,
                    head: &[],
                };
                let _ = absorb(a.records(), c, &mut self.wire, out, &mut |_| {});
            }
        }
    }

    /// The WAKE_AT time passed: the session's `timer` (its answer is as `ingest`'s: parts, events, CLOSE).
    pub fn timer(
        &mut self,
        out: &mut Vec<u8>,
        on: &mut dyn FnMut(Event<'_>),
    ) -> Result<Flow, String> {
        let answer = self
            .handle
            .timer(&mut self.buf)
            .map_err(|e| format!("timer: {e:?}"))?;
        if answer.status != Status::OK {
            return Err(format!("timer answered status {}", answer.status.0));
        }
        absorb(answer.records(), Call::Timer, &mut self.wire, out, on)
    }

    /// Sends `pieces` (a set of E_HEAD, E_BODY, E_TRAILERS, E_END, in that order, one entry of `parts` each) on
    /// `stream` (0 with E_HEAD dials a new stream on a client session: [`Event::Opened`] names it). `arg` is
    /// E_BODY's MSG_* flags, else E_HEAD's SH_* flags.
    pub fn emit(
        &mut self,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: &[&[u8]],
        out: &mut Vec<u8>,
        on: &mut dyn FnMut(Event<'_>),
    ) -> Result<Flow, String> {
        let mut views = [Bytes::EMPTY; 4];
        for (view, part) in views.iter_mut().zip(parts) {
            *view = Bytes::new(part);
        }
        let views = views.get(..parts.len().min(4)).unwrap_or_default();
        let head: &[u8] = if pieces & t::E_HEAD != 0 {
            parts.first().copied().unwrap_or_default()
        } else {
            &[]
        };
        let body_at = usize::from(pieces & t::E_HEAD != 0);
        let body = if pieces & t::E_BODY != 0 {
            parts.get(body_at).map_or(0, |b| b.len())
        } else {
            0
        };
        self.wire
            .asked(stream, pieces, u64::try_from(body).unwrap_or(u64::MAX), &[]);
        let answer = self
            .handle
            .emit(&mut self.buf, stream, pieces, arg, 0, views)
            .map_err(|e| format!("emit: {e:?}"))?;
        if answer.status != Status::OK {
            return Err(format!("emit answered status {}", answer.status.0));
        }
        let call = Call::Emit {
            piece: pieces,
            stream,
            head,
        };
        absorb(answer.records(), call, &mut self.wire, out, on)
    }
}

/// Reads one answer (checked whole by the SDK's decoder and the session's `Wire` first): the bytes to write go to
/// `out`, the stream events to `on`.
fn absorb(
    recs: Records<'_>,
    call: Call<'_>,
    wire: &mut Wire,
    out: &mut Vec<u8>,
    on: &mut dyn FnMut(Event<'_>),
) -> Result<Flow, String> {
    let mut flow = Flow::default();
    decode(recs, call, wire, &mut |item: TransportOut<'_>| match item {
        TransportOut::Session { multiplex, .. } => flow.multiplex = multiplex,
        TransportOut::WirePart { bytes, .. } => out.extend_from_slice(bytes),
        TransportOut::WireEnd { how, .. } => flow.close |= how == t::END_SHUTDOWN,
        TransportOut::Close { .. } => flow.close = true,
        TransportOut::NoNewStreams => flow.no_new = true,
        TransportOut::WakeAt(at) => flow.wake = Some(at),
        TransportOut::Taken(n) => flow.taken = usize::try_from(n).unwrap_or(usize::MAX),
        TransportOut::StreamHead {
            stream,
            end_stream: end,
            head,
        } => on(Event::Head { stream, end, head }),
        TransportOut::StreamBody {
            stream,
            flags,
            bytes,
        } => on(Event::Body {
            stream,
            flags,
            bytes,
        }),
        TransportOut::StreamTrailers { stream, pairs } => on(Event::Trailers { stream, pairs }),
        TransportOut::StreamEnd(stream) => on(Event::End(stream)),
        TransportOut::StreamReset { stream, .. } => on(Event::Reset(stream)),
        TransportOut::StreamOpened(stream) => on(Event::Opened(stream)),
        TransportOut::Upgrade { protocol } => on(Event::Upgrade(protocol)),
        TransportOut::Leftover(bytes) => on(Event::Leftover(bytes)),
        _ => {}
    })
    .map_err(|bad| format!("the transport's answer is refused: {bad:?}"))?;
    Ok(flow)
}

/// A request head's method and target (H_METHOD, H_PATH), read from its records.
pub fn method_and_target(head: Records<'_>) -> (&str, &str) {
    let (mut method, mut target) = ("", "");
    for rec in head.flatten() {
        match rec.tag {
            generic::H_METHOD => method = rec.text().unwrap_or_default(),
            generic::H_PATH => target = rec.text().unwrap_or_default(),
            _ => {}
        }
    }
    (method, target)
}

/// An opened plane instance: the SDK's proxy, and the ADDED items its image's revision may state.
pub struct Plane {
    proxy: p::Proxy,
    additions: Additions,
    describe: Vec<u8>,
    want_keys: Vec<Box<str>>,
    project_keys: Vec<Box<str>>,
    content_type: Option<Box<str>>,
    output_content_type: Option<Box<str>>,
    label_facts: Vec<(u32, Box<str>)>,
}

impl std::fmt::Debug for Plane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plane")
            .field("name", &self.proxy.instance().name)
            .finish()
    }
}

impl Plane {
    /// Opens `image` as the plane instance `name` with `settings` (its JSON settings bag), its NEEDs answered over
    /// `opening`, its declared endpoints judged under `accept`.
    pub fn open(
        image: &Image,
        name: &str,
        settings: &[u8],
        opening: Option<&Opening>,
        accept: Accept,
    ) -> Result<Arc<Self>, Refusal> {
        let (instance, _) = image.open::<p::Marker>(name, settings, opening, accept)?;
        let proxy = p::Proxy::bind(instance)
            .ok_or_else(|| refused(format!("plugin `{}` is not a plane", image.alias)))?;
        let describe = image.describe().map_err(|s| {
            refused(format!(
                "plugin `{}` did not describe itself: {}",
                image.alias, s.0
            ))
        })?;
        let additions = additions_of(KindCode::Plane, image.revision);
        let mut want_keys: Vec<Box<str>> = Vec::new();
        let mut project_keys: Vec<Box<str>> = Vec::new();
        let mut content_type: Option<Box<str>> = None;
        let mut output_content_type: Option<Box<str>> = None;
        let mut label_facts: Vec<(u32, Box<str>)> = Vec::new();
        for rec in Records::new(&describe).flatten() {
            match rec.tag {
                p::tag::D_WANT_KEY => {
                    if let Ok(text) = rec.text() {
                        want_keys.push(Box::from(text));
                    }
                }
                p::tag::D_PROJECT_KEY => {
                    if let Ok(text) = rec.text() {
                        project_keys.push(Box::from(text));
                    }
                }
                p::tag::D_CONTENT_TYPE => {
                    if let Ok(text) = rec.text() {
                        content_type = Some(Box::from(text));
                    }
                }
                p::tag::D_OUTPUT_CONTENT_TYPE => {
                    if let Ok(text) = rec.text() {
                        output_content_type = Some(Box::from(text));
                    }
                }
                p::tag::D_FACT_KEY => {
                    if let Ok((decl, tail)) = rec.pod_tail::<p::KeyDeclRec>() {
                        if decl.flags & p::FK_LABEL != 0 {
                            if let Ok(text) = std::str::from_utf8(tail) {
                                if !text.is_empty() {
                                    label_facts.push((decl.key, Box::from(text)));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(Arc::new(Self {
            proxy,
            additions,
            describe,
            want_keys,
            project_keys,
            content_type,
            output_content_type,
            label_facts,
        }))
    }

    /// `--validate`'s open of `image` as the plane instance `name` (rc1's DRY_RUN check): its CHECK alone, every NEED
    /// denied; `Ok` holds rc1's private-reach lines.
    pub fn check(
        image: &Image,
        name: &str,
        settings: &[u8],
        accept: Accept,
    ) -> Result<Vec<String>, Refusal> {
        image.check::<p::Marker>(name, settings, accept)
    }

    /// The image's describe items (routes, provider schema, protocol auth).
    pub fn describe(&self) -> Records<'_> {
        Records::new(&self.describe)
    }

    /// The ADDED plane items the image's revision may state (its answers are judged under them).
    pub fn additions(&self) -> Additions {
        self.additions
    }

    /// Capacity names declared via `D_WANT_KEY` (valid keys for `W_NEEDS`).
    pub fn want_keys(&self) -> &[Box<str>] {
        &self.want_keys
    }

    /// Hook projection field names declared via `D_PROJECT_KEY`.
    #[must_use]
    pub fn project_keys(&self) -> &[Box<str>] {
        &self.project_keys
    }

    /// Projected content document type declared via `D_CONTENT_TYPE`.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Output document type declared via `D_OUTPUT_CONTENT_TYPE`.
    #[must_use]
    pub fn output_content_type(&self) -> Option<&str> {
        self.output_content_type.as_deref()
    }

    /// Label facts declared via `D_FACT_KEY` with `FK_LABEL`: `(key, name)`.
    #[must_use]
    pub fn label_facts(&self) -> &[(u32, Box<str>)] {
        &self.label_facts
    }

    /// A buffer for one plane call's answer.
    pub fn buffer() -> HostOut {
        BufQueues::global().acquire(OUT_MAX)
    }

    /// `request`: opens the request's session (none when the plane answered without one).
    pub fn request<'o>(
        &self,
        buf: &'o mut HostOut,
        req: &PlaneReq<'_>,
        body: &[u8],
    ) -> Result<(Option<p::SessionHandle>, Answer<'o>), String> {
        self.proxy
            .request(buf, req, body)
            .map_err(|e| format!("request: {e:?}"))
    }

    /// `probe` (FB_PROBES): opens one health probe of `target`'s member; its answer states the probe request.
    pub fn probe<'o>(
        &self,
        buf: &'o mut HostOut,
        target: &Target<'_>,
    ) -> Result<(Option<p::SessionHandle>, Answer<'o>), String> {
        self.proxy
            .probe(buf, target)
            .map_err(|e| format!("probe: {e:?}"))
    }

    /// `render` (sessionless): a core decision in the client's protocol, `what` RENDER_REFUSAL (arg = one REFUSAL)
    /// or RENDER_CATALOG (arg = CAT_MEMBER*).
    pub fn render<'o>(
        &self,
        buf: &'o mut HostOut,
        req: &PlaneReq<'_>,
        what: u32,
        arg: &[u8],
    ) -> Result<Answer<'o>, String> {
        self.proxy
            .render(buf, req, what, arg)
            .map_err(|e| format!("render: {e:?}"))
    }

    /// `upstream`: encodes exchange 0 of one attempt.
    pub fn upstream<'o>(
        session: &mut p::SessionHandle,
        buf: &'o mut HostOut,
        target: &Target<'_>,
    ) -> Result<Answer<'o>, String> {
        session
            .upstream(buf, target)
            .map_err(|e| format!("upstream: {e:?}"))
    }

    /// `rewrite`: hands a hook's rewritten conversation/content document back to the plane.
    pub fn rewrite<'o>(
        session: &mut p::SessionHandle,
        buf: &'o mut HostOut,
        conversation: &[u8],
    ) -> Result<Answer<'o>, String> {
        session
            .rewrite(buf, conversation)
            .map_err(|e| format!("rewrite: {e:?}"))
    }

    /// `piece`: bytes or core events for exchange 0.
    pub fn piece<'o>(
        session: &mut p::SessionHandle,
        buf: &'o mut HostOut,
        from: u32,
        flags: u32,
        bytes: &[u8],
    ) -> Result<Answer<'o>, String> {
        Self::piece_on(session, buf, from, 0, flags, bytes)
    }

    /// `piece`: bytes or core events for `exchange` (exchange 0, or one the plane's UP_NEW opened).
    pub fn piece_on<'o>(
        session: &mut p::SessionHandle,
        buf: &'o mut HostOut,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
    ) -> Result<Answer<'o>, String> {
        session
            .piece(buf, from, exchange, flags, bytes)
            .map_err(|e| format!("piece: {e:?}"))
    }

    /// Method bitmask declared by this plane image (`M_*` bits).
    pub fn methods(&self) -> u64 {
        self.proxy.instance().methods
    }

    /// `demux`: pure routing of one inbound channel message.
    pub fn demux<'o>(
        &self,
        buf: &'o mut HostOut,
        key: &str,
        msg: &[u8],
    ) -> Result<Answer<'o>, String> {
        self.proxy
            .demux(buf, key, msg)
            .map_err(|e| format!("demux: {e:?}"))
    }

    /// `channel`: prepares a stdio command channel on a session.
    pub fn channel<'o>(
        session: &mut p::SessionHandle,
        buf: &'o mut HostOut,
        target: &Target<'_>,
    ) -> Result<Answer<'o>, String> {
        session
            .channel(buf, target)
            .map_err(|e| format!("channel: {e:?}"))
    }

    /// `end`: the request is over; the session is consumed.
    pub fn end(session: p::SessionHandle, buf: &mut HostOut) -> Result<Answer<'_>, String> {
        session.end(buf).map_err(|e| format!("end: {e:?}"))
    }

    /// `admin`: cold administrative call (`ADMIN_TICK`, `ADMIN_CARRIER_END`).
    pub async fn admin(
        &self,
        op: u32,
        arg: &[u8],
    ) -> Result<busbar_plugin_sdk::host_side::answer::OwnedAnswer, String> {
        let req = BufQueues::global()
            .acquire_with(OUT_MAX, arg)
            .map_err(|_| format!("admin({op}): arg exceeds buffer limit"))?;
        let dl = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let caller = make_caller(
            self.proxy.instance(),
            KindCode::Plane,
            dl,
            CallStack::default(),
        );
        let needs = crate::needs::Host;
        let mut driver = Driver::new(&needs, caller);
        self.proxy
            .admin(&mut driver, req, op)
            .await
            .map_err(|e| format!("admin({op}): {e:?}"))
    }
}

/// What one auth instance's `verify` said of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The credential is this instance's and it identified the caller: its ID_SUBJECT, its ID_GROUPs (the roles its
    /// role bindings judge) and the replay claim it states (REPLAY: the claim key and how long a replay is refused).
    Identity {
        subject: String,
        groups: Vec<String>,
        replay: Option<(Vec<u8>, u64)>,
    },
    /// No credential this instance reads was presented (REFUSED NOT_MINE): the chain goes on.
    NotMine,
    /// A credential it reads was presented and refused (BAD_CREDENTIAL, EXPIRED, SECURITY_CHECK, KEYS_STALE, or a
    /// core-issued lookup this core does not serve): terminal for the chain.
    Rejected,
    /// The instance could not judge (FAILED, a fault, a broken answer): the chain fails closed.
    Unavailable(String),
}

/// One `verify` call's answer: a verdict, or the id of the core-issued credential it wants looked up.
enum Once {
    Verdict(Verdict),
    Wanted(Box<str>),
}

/// An opened auth instance: the SDK's proxy over it. `verify` is the one call this core makes.
pub struct Auth {
    proxy: a::Proxy,
    /// The core-issued credential kind its image declares (D_ISSUED_KIND) and the shape core mints it in
    /// (D_ISSUED_SHAPE), when it declares one.
    issued: Option<(
        Box<str>,
        busbar_plugin_sdk::host_side::codec::auth::IssuedShape,
    )>,
    /// The operator grants the instance its issued kind (`identity-providers.<name>.issued_kinds`): only then does
    /// core look a credential up for it, and an identity it verifies names a credential core issued.
    granted: bool,
    /// Whether its credential covers the request body (FB_NEEDS_BODY).
    needs_body: bool,
    /// The most body bytes its credential covers, when it states D_BODY_MAX: it is
    /// lent a body of at most that size (or any bounded body when absent), and an empty one otherwise.
    body_max: Option<u64>,
    /// Declared fact bits (`FB_*`) from the image's manifest/describe.
    facts: u64,
    /// The endpoints its CHECK froze (what an outbound binding's FETCHes may reach).
    frozen: Box<[Endpoint]>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("name", &self.proxy.instance().name)
            .finish()
    }
}

impl Auth {
    /// `--validate`'s DRY_RUN check of `image` as the outbound binding `name` with `config` (rc1's
    /// `check_endpoints_with_refs`, and with the credential resolved its `judge_credential`): the CHECK alone, every
    /// NEED and host service denied, nothing opened. `secrets` are the resolved values bound into `config`, masked
    /// out of the plugin's text. The refusal is rc1's `OpenError`, displayed as its `OpenText`.
    pub fn check(
        image: &Image,
        name: &str,
        config: &[u8],
        secrets: &[&[u8]],
        accept: Accept,
    ) -> Result<(), Declined> {
        image.dry_run::<a::Marker>(name, config, secrets, accept)
    }

    /// `--validate`'s open and close of `image` as the outbound binding `name` with `config` (rc1's
    /// `open_auth_reserved` over the bootstrap NEEDs): the CHECK, then the open over `opening`, closed at once.
    pub fn probe(
        image: &Image,
        name: &str,
        config: &[u8],
        opening: &Opening,
        secrets: &[&[u8]],
        accept: Accept,
    ) -> Result<(), Declined> {
        image.probe::<a::Marker>(name, config, opening, secrets, accept)
    }

    /// Opens `image` as the auth instance `name` with `settings` (its JSON settings bag), its NEEDs answered over
    /// `opening`.
    pub fn open(
        image: &Image,
        name: &str,
        settings: &[u8],
        opening: Option<&Opening>,
        accept: Accept,
    ) -> Result<Arc<Self>, Refusal> {
        Self::open_granted(image, name, settings, &[], opening, accept)
    }

    /// `--validate`'s open of `image` as a chain's identity provider `name` (rc1's DRY_RUN check): its CHECK alone,
    /// R1 deferring what only a secret reference may name; rc1's private-reach lines.
    pub fn validate(
        image: &Image,
        name: &str,
        settings: &[u8],
        accept: Accept,
    ) -> Result<Vec<String>, Refusal> {
        image.check::<a::Marker>(name, settings, accept)
    }

    /// [`Self::open`], the operator granting it the issued kinds `kinds` (`issued_kinds`). A describe whose issued
    /// kind and shape do not read refuses the open.
    pub fn open_granted(
        image: &Image,
        name: &str,
        settings: &[u8],
        kinds: &[String],
        opening: Option<&Opening>,
        accept: Accept,
    ) -> Result<Arc<Self>, Refusal> {
        let refused = |why: String| Refusal::new(PLUGIN_REFUSED, why);
        let describe = image.describe().map_err(|status| {
            refused(format!(
                "plugin `{}` did not describe itself: {}",
                image.alias, status.0
            ))
        })?;
        let issued =
            busbar_plugin_sdk::host_side::codec::auth::decode_issued_shape(Records::new(&describe))
                .map_err(|bad| {
                    refused(format!(
                        "plugin `{}` declares an issued credential it cannot shape: {bad:?}",
                        image.alias
                    ))
                })?;
        let needs_body = image.masks().1 & a::FB_NEEDS_BODY != 0;
        let body_max = Records::new(&describe)
            .flatten()
            .find(|rec| rec.tag == a::tag::D_BODY_MAX)
            .and_then(|rec| rec.pod::<busbar_plugin_sdk::records::U64Rec>().ok())
            .map(|max| max.value)
            .filter(|_| needs_body);
        let granted = issued
            .as_ref()
            .is_some_and(|(kind, _)| kinds.iter().any(|granted| **granted == **kind));
        let (instance, frozen) = image.open::<a::Marker>(name, settings, opening, accept)?;
        let proxy = a::Proxy::bind(instance)
            .ok_or_else(|| refused(format!("plugin `{}` is not an auth plugin", image.alias)))?;
        Ok(Arc::new(Self {
            proxy,
            issued,
            granted,
            needs_body,
            body_max,
            facts: image.masks().1,
            frozen,
        }))
    }

    /// The image's declared fact bits (`FB_*`).
    #[must_use]
    pub fn facts(&self) -> u64 {
        self.facts
    }

    /// The issued kind its image declares and the shape core mints it in.
    pub fn issued(
        &self,
    ) -> Option<(
        &str,
        &busbar_plugin_sdk::host_side::codec::auth::IssuedShape,
    )> {
        self.issued.as_ref().map(|(kind, shape)| (&**kind, shape))
    }

    /// The endpoints its CHECK froze.
    pub fn frozen(&self) -> &[Endpoint] {
        &self.frozen
    }

    /// The issued kind the operator granted it, when it holds one.
    pub fn granted_kind(&self) -> Option<&str> {
        self.issued
            .as_ref()
            .filter(|_| self.granted)
            .map(|(kind, _)| &**kind)
    }

    /// `verify` (sync, pure compute) of one request head: `headers` are the head's lines as received. An ISSUED_WANTED
    /// answer is served once, and only for an instance granted its issued kind: `lookup(kind, id)` is the credential's
    /// secret (empty when no live credential has that id), handed back on a second call; anything else refuses.
    pub fn verify(&self, asked: &AuthIn<'_>, lookup: &dyn Fn(&str, &str) -> Vec<u8>) -> Verdict {
        let mut secret = Vec::new();
        let mut flags = 0;
        loop {
            let verdict = self.verify_once(asked, &secret, flags);
            secret.fill(0);
            match verdict {
                Once::Wanted(id) => match self.granted_kind().filter(|_| flags == 0) {
                    Some(kind) => {
                        secret = lookup(kind, &id);
                        flags = a::REQ_ISSUED_LOOKED_UP;
                    }
                    None => return Verdict::Rejected,
                },
                Once::Verdict(verdict) => return verdict,
            }
        }
    }

    fn verify_once(&self, asked: &AuthIn<'_>, issued: &[u8], flags: u32) -> Once {
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        // The body is lent only to an instance that reads it (FB_NEEDS_BODY), and only within D_BODY_MAX if stated.
        let body = if self.needs_body
            && self
                .body_max
                .is_none_or(|max| u64::try_from(asked.body.len()).is_ok_and(|len| len <= max))
        {
            asked.body
        } else {
            &[][..]
        };
        let lent = AuthIn {
            method: asked.method,
            path: asked.path,
            query: asked.query,
            authority: asked.authority,
            headers: asked.headers,
            peer: asked.peer,
            tls_peer_cert: asked.tls_peer_cert,
            body,
            now_s: asked.now_s,
        };
        let req = auth_req(&lent, issued, flags);
        let answer = match self.proxy.verify(&mut buf, &req) {
            Ok(answer) => answer,
            Err(error) => return Once::Verdict(Verdict::Unavailable(format!("verify: {error:?}"))),
        };
        if answer.status == Status::REFUSED {
            return Once::Verdict(match answer.fail() {
                Some((code, _)) if code == a::NOT_MINE => Verdict::NotMine,
                _ => Verdict::Rejected,
            });
        }
        if answer.status != Status::OK {
            let why = format!("verify answered status {}", answer.status.0);
            return Once::Verdict(Verdict::Unavailable(why));
        }
        Once::Verdict(match decode_verify_ok(answer.records()) {
            Ok(VerifyRead::Identity(identity)) => {
                let recs = || Records::new(identity.recs.as_slice()).flatten();
                let subject = recs()
                    .find(|rec| rec.tag == generic::ID_SUBJECT)
                    .and_then(|rec| rec.text().ok().map(str::to_owned));
                let groups = recs()
                    .filter(|rec| rec.tag == generic::ID_GROUP)
                    .filter_map(|rec| rec.text().ok().map(str::to_owned))
                    .collect();
                let replay = identity
                    .replay
                    .as_ref()
                    .map(|(key, ttl)| (key.to_vec(), *ttl));
                match subject {
                    Some(subject) if !subject.is_empty() => Verdict::Identity {
                        subject,
                        groups,
                        replay,
                    },
                    _ => Verdict::Unavailable("verify named no subject".to_owned()),
                }
            }
            // A core-issued credential lookup: served by [`Self::verify`], at most once.
            Ok(VerifyRead::IssuedWanted(id)) => return Once::Wanted(id),
            Err(bad) => Verdict::Unavailable(format!("verify's answer is refused: {bad:?}")),
        })
    }

    /// The credential lines of one upstream request (`outbound`, an async chain through the SDK's `Driver`, every NEED
    /// answered by `needs`, until `deadline`): the plugin's SET_HEADER lines and how long they hold (F_CACHE_S), or the
    /// refusal's code (its FAIL code; R_DENIED when it names none). `min_valid_s` is core's refresh-ahead margin.
    pub async fn outbound<N: busbar_plugin_sdk::host_side::needs::Needs>(
        &self,
        needs: &N,
        target: (&str, &str),
        min_valid_s: u32,
        deadline: std::time::Instant,
    ) -> Result<busbar_plugin_sdk::host_side::codec::auth::OutboundAnswer, u32> {
        self.outbound_for(needs, target, (&[], None), min_valid_s, false, deadline)
            .await
    }

    /// [`Self::outbound`] for one request: its head's lines and, for a style that signs the body, the body's
    /// SHA-256 (a request-signing scheme signs over them).
    pub async fn outbound_for<N: busbar_plugin_sdk::host_side::needs::Needs>(
        &self,
        needs: &N,
        target: (&str, &str),
        (lines, body_sha256): (&[busbar_plugin_sdk::types::Pair<'_>], Option<[u8; 32]>),
        min_valid_s: u32,
        framed: bool,
        deadline: std::time::Instant,
    ) -> Result<busbar_plugin_sdk::host_side::codec::auth::OutboundAnswer, u32> {
        use busbar_plugin_sdk::fail::refused::R_DENIED;
        use busbar_plugin_sdk::host_side::codec::auth::{
            decode_outbound, encode_outbound, UpstreamIn,
        };
        let inst = self.proxy.instance();
        let caller = make_caller(inst, KindCode::Auth, deadline, CallStack::default());
        let mut req = BufQueues::global().acquire(OUT_MAX);
        let asked = UpstreamIn {
            method: target.0,
            url: target.1,
            headers: busbar_plugin_sdk::host_side::codec::auth::Head::Pairs(lines),
            body_sha256,
            caller_cred: &[],
            scope: None,
            caller_grant: None,
            min_valid_s,
            framed,
        };
        encode_outbound(&mut req, &asked).map_err(|_| R_DENIED)?;
        let mut driver = busbar_plugin_sdk::host_side::Driver::new(needs, caller);
        let owned = self
            .proxy
            .outbound(&mut driver, req)
            .await
            .map_err(|_| R_DENIED)?;
        let answer = owned.answer();
        if answer.status != Status::OK {
            return Err(answer.fail().map_or(R_DENIED, |(code, _)| code));
        }
        decode_outbound(answer.records(), framed).map_err(|_| R_DENIED)
    }

    /// `frame` (auth `M_FRAME`): wrap one message of a held open-body stream under `chain`.
    pub async fn frame<N: busbar_plugin_sdk::host_side::needs::Needs>(
        &self,
        needs: &N,
        chain: &[u8],
        payload: &[u8],
        last: bool,
        deadline: std::time::Instant,
    ) -> Result<busbar_plugin_sdk::host_side::codec::auth::FrameOut, u32> {
        use busbar_plugin_sdk::fail::refused::R_DENIED;
        use busbar_plugin_sdk::host_side::codec::auth::{decode_frame, encode_frame, FrameIn};
        let inst = self.proxy.instance();
        let caller = make_caller(inst, KindCode::Auth, deadline, CallStack::default());
        let mut req = BufQueues::global().acquire(OUT_MAX);
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        encode_frame(
            &mut req,
            &FrameIn {
                chain,
                payload,
                last,
                now_s,
            },
        )
        .map_err(|_| R_DENIED)?;
        let mut driver = busbar_plugin_sdk::host_side::Driver::new(needs, caller);
        let owned = self
            .proxy
            .frame(&mut driver, req)
            .await
            .map_err(|_| R_DENIED)?;
        let answer = owned.answer();
        if answer.status != Status::OK {
            return Err(answer.fail().map_or(R_DENIED, |(code, _)| code));
        }
        decode_frame(answer.records(), payload.len()).map_err(|_| R_DENIED)
    }

    /// Masks `value` (bound to secret handle `handle`) in everything the instance logs or fails with.
    pub fn masking(&self, handle: u32, value: &[u8]) {
        self.proxy.instance().scrub.register(handle, &[value]);
    }

    /// `outbound` presenting a caller connection's stored grant (`O_CALLER_GRANT`).
    pub async fn outbound_grant<N: busbar_plugin_sdk::host_side::needs::Needs>(
        &self,
        needs: &N,
        target: (&str, &str),
        grant: &[u8],
        min_valid_s: u32,
        deadline: std::time::Instant,
    ) -> Result<busbar_plugin_sdk::host_side::codec::auth::OutboundAnswer, u32> {
        use busbar_plugin_sdk::fail::refused::R_DENIED;
        use busbar_plugin_sdk::host_side::codec::auth::{
            decode_outbound, encode_outbound, UpstreamIn,
        };
        let inst = self.proxy.instance();
        let caller = make_caller(inst, KindCode::Auth, deadline, CallStack::default());
        let mut req = BufQueues::global().acquire(OUT_MAX);
        let asked = UpstreamIn {
            method: target.0,
            url: target.1,
            headers: busbar_plugin_sdk::host_side::codec::auth::Head::Pairs(&[]),
            body_sha256: None,
            caller_cred: &[],
            scope: None,
            caller_grant: Some(grant),
            min_valid_s,
            framed: false,
        };
        encode_outbound(&mut req, &asked).map_err(|_| R_DENIED)?;
        let mut driver = busbar_plugin_sdk::host_side::Driver::new(needs, caller);
        let owned = self
            .proxy
            .outbound(&mut driver, req)
            .await
            .map_err(|_| R_DENIED)?;
        let answer = owned.answer();
        if answer.status != Status::OK {
            return Err(answer.fail().map_or(R_DENIED, |(code, _)| code));
        }
        decode_outbound(answer.records(), false).map_err(|_| R_DENIED)
    }

    /// `login` (`LOGIN_BEGIN` / `LOGIN_COMPLETE`), returning the decoded `LoginRead` or the refusal code.
    pub async fn login<N: busbar_plugin_sdk::host_side::needs::Needs>(
        &self,
        needs: &N,
        step: u32,
        connect: bool,
        input: &busbar_plugin_sdk::host_side::codec::auth::LoginIn<'_>,
        deadline: std::time::Instant,
    ) -> Result<busbar_plugin_sdk::host_side::codec::auth::LoginRead, u32> {
        use busbar_plugin_sdk::fail::refused::R_DENIED;
        use busbar_plugin_sdk::host_side::codec::auth::{decode_login, encode_login};
        let inst = self.proxy.instance();
        let caller = make_caller(inst, KindCode::Auth, deadline, CallStack::default());
        let mut req = BufQueues::global().acquire(OUT_MAX);
        encode_login(&mut req, input).map_err(|_| R_DENIED)?;
        let mut driver = busbar_plugin_sdk::host_side::Driver::new(needs, caller);
        let owned = self
            .proxy
            .login(&mut driver, req, step)
            .await
            .map_err(|_| R_DENIED)?;
        let answer = owned.answer();
        if answer.status != Status::OK {
            return Err(answer.fail().map_or(R_DENIED, |(code, _)| code));
        }
        decode_login(step, connect, answer.records()).map_err(|_| R_DENIED)
    }
}

/// Decoded describe metadata for a `KindCode::Secret` image.
#[derive(Clone, Debug)]
pub struct SecretMeta {
    pub sugars: Vec<scodec::SugarItem>,
    pub ref_schema: Option<Box<str>>,
    pub resolves_offline: bool,
}

/// An opened `KindCode::Secret` plugin instance.
pub struct Secret {
    proxy: SecretProxy,
    meta: SecretMeta,
    bound: crate::needs::Bound,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Secret")
            .field(&self.proxy.instance().name)
            .finish()
    }
}

impl Secret {
    /// Decodes `D_SUGAR`, `D_REF_SCHEMA`, and `D_RESOLVES_OFFLINE` from `image`'s describe output.
    /// Security invariant: refuses any non-linked (dropped-in) image declaring `D_RESOLVES_OFFLINE`.
    pub fn describe_meta(image: &Image) -> Result<SecretMeta, Refusal> {
        let fail = |why: &str| {
            refused(format!(
                "secret plugin `{}` describe refused: {why}",
                image.alias
            ))
        };
        if image.kind != KindCode::Secret {
            return Err(fail("plugin is not a secret source"));
        }
        let items = image
            .describe()
            .map_err(|st| fail(&format!("describe answered status {}", st.0)))?;
        let sugars = scodec::decode_sugars(Records::new(&items))
            .map_err(|e| fail(&format!("invalid D_SUGAR: {e:?}")))?;
        let resolves_offline = scodec::decode_resolves_offline(Records::new(&items))
            .map_err(|e| fail(&format!("invalid D_RESOLVES_OFFLINE: {e:?}")))?;
        if resolves_offline && !image.bundled {
            return Err(fail("describe.resolves_offline: only compiled-in secret images may declare D_RESOLVES_OFFLINE"));
        }
        let mut ref_schema: Option<Box<str>> = None;
        for rec in Records::new(&items) {
            let rec = rec.map_err(|e| fail(&format!("malformed describe record: {e:?}")))?;
            if rec.tag == s::tag::D_REF_SCHEMA {
                if ref_schema.is_some() {
                    return Err(fail("duplicate D_REF_SCHEMA"));
                }
                ref_schema = Some(
                    rec.text()
                        .map_err(|_| fail("D_REF_SCHEMA is not valid UTF-8"))?
                        .into(),
                );
            }
        }
        Ok(SecretMeta {
            sugars,
            ref_schema,
            resolves_offline,
        })
    }

    /// `--validate` dry-run check of a secret plugin instance.
    pub fn check(
        image: &Image,
        name: &str,
        config: &[u8],
        accept: Accept,
    ) -> Result<Vec<String>, Refusal> {
        let _ = Self::describe_meta(image)?;
        image.check::<s::Marker>(name, config, accept)
    }

    /// Opens a secret plugin instance named `name` with JSON `config`.
    pub fn open(
        image: &Image,
        name: &str,
        config: &[u8],
        opening: &Opening,
        accept: Accept,
    ) -> Result<Self, Refusal> {
        let meta = Self::describe_meta(image)?;
        let (instance, frozen) = image.open::<s::Marker>(name, config, Some(opening), accept)?;
        let proxy = SecretProxy::bind(instance)
            .ok_or_else(|| refused(format!("plugin `{}` is not a secret source", image.alias)))?;
        Ok(Self {
            proxy,
            meta,
            bound: opening.bound(name, frozen).accepting(accept),
        })
    }

    pub fn meta(&self) -> &SecretMeta {
        &self.meta
    }
    pub fn instance_id(&self) -> u64 {
        self.proxy.instance().id
    }
    pub fn name(&self) -> &str {
        &self.proxy.instance().name
    }

    /// Resolves one reference (`settings_json`) through the ABI with cycle guard on `stack`.
    pub async fn resolve(
        &self,
        settings_json: &[u8],
        stack: CallStack,
    ) -> Result<scodec::SecretValue, Refusal> {
        let inst = self.proxy.instance();
        if stack.contains(inst.id) {
            return Err(refused(format!(
                "secret source '{}' resolution cycle detected",
                inst.name
            )));
        }
        let Some(next_stack) = stack.push(inst.id) else {
            return Err(refused(format!(
                "secret source '{}' exceeded resolution depth limit",
                inst.name
            )));
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let caller = make_caller(inst, KindCode::Secret, deadline, next_stack);
        let mut req = BufQueues::global().acquire(OUT_MAX);
        scodec::encode_reference(&mut req, settings_json).map_err(|_| {
            refused(format!(
                "secret '{}' reference exceeds buffer limit",
                inst.name
            ))
        })?;
        let mut driver = Driver::new(&self.bound, caller);
        let owned =
            self.proxy.resolve(&mut driver, req).await.map_err(|e| {
                refused(format!("secret '{}' resolve call failed: {e:?}", inst.name))
            })?;
        let answer = owned.answer();
        if answer.status != Status::OK {
            let (code, msg) = answer.fail().map_or_else(
                || (PLUGIN_REFUSED, format!("status {}", answer.status.0)),
                |(c, text)| {
                    let text = busbar_plugin_sdk::host_side::scrub::fail_text(&inst.scrub, text);
                    (
                        u16::try_from(c).unwrap_or(PLUGIN_REFUSED),
                        text.into_owned(),
                    )
                },
            );
            return Err(Refusal::new(code, msg));
        }
        scodec::answer_value(answer.records()).map_err(|e| {
            refused(format!(
                "secret '{}' returned malformed answer: {e:?}",
                inst.name
            ))
        })
    }
}

/// Decoded verdict returned by a `KindCode::Hook` call.
#[derive(Clone, Debug, Default)]
pub struct HookOutcome {
    pub verb: u32,
    pub reject_status: Option<u16>,
    pub order: Vec<u32>,
    pub restrict: Vec<Box<str>>,
    pub message: Option<String>,
    pub rewrite: Option<Vec<u8>>,
}

/// Decoded describe metadata for a `KindCode::Hook` image.
#[derive(Clone, Debug)]
pub struct HookMeta {
    pub points: u32,
    pub words: Vec<Box<str>>,
    pub revision: u32,
    pub is_io: bool,
    pub wants_content: bool,
}

/// An opened `KindCode::Hook` plugin instance (sync `M_ON` or async `M_ON_IO`).
pub struct Hook {
    proxy: HookProxy,
    meta: HookMeta,
    bound: Arc<crate::needs::Bound>,
}

impl std::fmt::Debug for Hook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Hook")
            .field(&self.proxy.instance().name)
            .finish()
    }
}

impl Hook {
    /// Decodes `D_POINTS`, `D_WORD`, `D_METHODS` (`M_ON_IO`), and `D_FACTS` (`FB_WANTS_CONTENT`).
    pub fn describe_meta(image: &Image) -> Result<HookMeta, Refusal> {
        let alias = &image.alias;
        let fail = |why: &str| refused(format!("hook plugin `{alias}` describe refused: {why}"));
        if image.kind != KindCode::Hook {
            return Err(fail("plugin is not a hook"));
        }
        let items = image
            .describe()
            .map_err(|s| fail(&format!("status {}", s.0)))?;
        let words = hcodec::decode_words(Records::new(&items))
            .map_err(|e| fail(&format!("invalid D_WORD: {e:?}")))?;
        let mut points = 0u32;
        for rec in Records::new(&items) {
            let rec = rec.map_err(|e| fail(&format!("malformed describe record: {e:?}")))?;
            if rec.tag == h::tag::D_POINTS {
                let p = rec
                    .pod::<h::Points>()
                    .map_err(|_| fail("malformed D_POINTS"))?;
                points |= p.mask;
            }
        }
        let (methods, facts) = image.masks();
        Ok(HookMeta {
            points,
            words,
            revision: image.revision,
            is_io: methods & h::M_ON_IO != 0,
            wants_content: facts & h::FB_WANTS_CONTENT != 0,
        })
    }

    /// `--validate` dry-run check of a hook instance.
    pub fn check(
        image: &Image,
        name: &str,
        config: &[u8],
        accept: Accept,
    ) -> Result<Vec<String>, Refusal> {
        let _ = Self::describe_meta(image)?;
        image.check::<h::Marker>(name, config, accept)
    }

    /// Opens a hook instance named `name` with JSON `config`.
    pub fn open(
        image: &Image,
        name: &str,
        config: &[u8],
        opening: &Opening,
        accept: Accept,
    ) -> Result<Self, Refusal> {
        let meta = Self::describe_meta(image)?;
        let (instance, frozen) = image.open::<h::Marker>(name, config, Some(opening), accept)?;
        let proxy = HookProxy::bind(instance)
            .ok_or_else(|| refused(format!("plugin `{}` is not a hook", image.alias)))?;
        Ok(Self {
            proxy,
            meta,
            bound: Arc::new(opening.bound(name, frozen).accepting(accept)),
        })
    }

    pub fn meta(&self) -> &HookMeta {
        &self.meta
    }
    pub fn name(&self) -> &str {
        &self.proxy.instance().name
    }

    /// Validates revision and `D_POINTS` for binding at `STAGE_SEND` / `STAGE_OUTPUT`.
    pub fn validate_send_output(&self, tap: bool) -> Result<(), hcodec::SendOutputBind> {
        hcodec::bind_send_output(self.meta.points, self.meta.revision, tap)
    }

    fn decode_outcome(&self, point: u32, answer: &Answer<'_>) -> Result<HookOutcome, String> {
        let inst = self.proxy.instance();
        let scrub =
            |s: &str| busbar_plugin_sdk::host_side::scrub::fail_text(&inst.scrub, s).into_owned();
        if answer.status != Status::OK {
            let msg = answer
                .fail()
                .map_or_else(|| format!("status {}", answer.status.0), |(_, t)| scrub(t));
            return Err(format!("hook '{}' failed: {msg}", inst.name));
        }
        if point == h::POINT_NOTIFY {
            return Ok(HookOutcome {
                verb: h::VERB_ABSTAIN,
                ..HookOutcome::default()
            });
        }
        let (v, _) = hcodec::decode_verdict(answer.records())
            .map_err(|e| format!("hook '{}' malformed verdict: {e:?}", inst.name))?;
        let reject_status = (v.verb == h::VERB_REJECT).then(|| {
            v.reject_status
                .filter(|s| (400..=499).contains(s))
                .unwrap_or(403)
        });
        Ok(HookOutcome {
            verb: v.verb,
            reject_status,
            order: v.order,
            restrict: v.restrict,
            message: v.message.map(scrub),
            rewrite: v.rewrite,
        })
    }

    /// Zero-spawn sync hot-path call (`M_ON`).
    pub fn call_sync(&self, point: u32, view_bytes: &[u8]) -> Result<HookOutcome, String> {
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let answer = self
            .proxy
            .on(&mut buf, point, view_bytes)
            .map_err(|e| format!("hook '{}' on() fault: {e:?}", self.proxy.instance().name))?;
        self.decode_outcome(point, &answer)
    }

    /// Calls `M_ON` synchronously when `!is_io`, or `M_ON_IO` asynchronously with `timeout`.
    pub async fn call(
        &self,
        point: u32,
        view_bytes: &[u8],
        timeout: std::time::Duration,
    ) -> Result<HookOutcome, String> {
        self.call_with_child(point, view_bytes, timeout, None).await
    }

    /// Calls `M_ON` or `M_ON_IO` with an optional per-call `op::CHILD` handler.
    pub async fn call_with_child(
        &self,
        point: u32,
        view_bytes: &[u8],
        timeout: std::time::Duration,
        child: Option<Arc<dyn crate::needs::ChildDispatch>>,
    ) -> Result<HookOutcome, String> {
        if !self.meta.is_io {
            return self.call_sync(point, view_bytes);
        }
        let inst = self.proxy.instance();
        let caller = make_caller(
            inst,
            KindCode::Hook,
            std::time::Instant::now() + timeout,
            CallStack::default(),
        );
        let mut req = BufQueues::global().acquire(OUT_MAX);
        req.put_bytes(view_bytes)
            .map_err(|_| format!("hook '{}' view exceeds buffer limit", inst.name))?;
        let needs = crate::needs::WithChild {
            inner: Arc::clone(&self.bound),
            child,
        };
        let mut driver = Driver::new(&needs, caller);
        let owned = tokio::time::timeout(timeout, self.proxy.on_io(&mut driver, req, point))
            .await
            .map_err(|_| format!("hook '{}' timed out", inst.name))?
            .map_err(|e| format!("hook '{}' on_io() fault: {e:?}", inst.name))?;
        self.decode_outcome(point, &owned.answer())
    }
}

/// Decoded describe metadata for a `KindCode::Export` image.
#[derive(Clone, Debug)]
pub struct ExportMeta {
    pub streams: u32,
    pub scopes: Vec<(u32, Box<str>)>,
    pub confirm: bool,
    pub span_records: bool,
    pub pending_capacity: Option<u64>,
    pub audit: Option<xcodec::AuditBounds>,
    pub first_party: bool,
    pub dest_paths: Vec<Box<str>>,
    pub scopes_path: Option<Box<str>>,
}

/// Decoded outcome of a telemetry `Export::deliver` call.
#[derive(Clone, Debug)]
pub enum DeliverOut {
    Ack {
        accepted: u64,
        custody: Option<(u32, u32)>,
    },
    Append {
        dest: u32,
        payload: Option<Vec<u8>>,
        accepted: u64,
    },
}

/// Decoded outcome of an `Export::deliver_audit` call (`STREAM_AUDIT`).
#[derive(Clone, Debug)]
pub enum AuditDeliverOut {
    Durable(xcodec::AuditMark),
    Gap(xcodec::AuditMark),
    Append { dest: u32, ack: xcodec::AuditMark },
    Retry,
}

/// An opened `KindCode::Export` plugin instance.
pub struct Export {
    proxy: ExportProxy,
    meta: ExportMeta,
    bound: crate::needs::Bound,
}

impl std::fmt::Debug for Export {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Export")
            .field(&self.proxy.instance().name)
            .finish()
    }
}

impl Export {
    /// Decodes `D_STREAMS`, `D_SCOPE`, `D_DELIVERY`, `D_AUDIT`, `D_DEST_PATH`, `D_SCOPES_PATH`.
    pub fn describe_meta(image: &Image) -> Result<ExportMeta, Refusal> {
        let alias = &image.alias;
        let fail = |why: &str| refused(format!("export plugin `{alias}` describe refused: {why}"));
        if image.kind != KindCode::Export {
            return Err(fail("plugin is not an exporter"));
        }
        let items = image
            .describe()
            .map_err(|s| fail(&format!("status {}", s.0)))?;
        let (methods, features) = image.masks();
        let recs = Records::new(&items);
        let desc = xcodec::decode_describe_items(recs, methods)
            .map_err(|e| fail(&format!("invalid describe items: {e:?}")))?;
        let pending_capacity = xcodec::decode_delivery(recs, methods)
            .map_err(|e| fail(&format!("invalid D_DELIVERY: {e:?}")))?;
        let audit = xcodec::decode_audit_bounds(recs, methods)
            .map_err(|e| fail(&format!("invalid D_AUDIT: {e:?}")))?;
        let (mut dest_paths, mut scopes_path) = (Vec::new(), None);
        for rec in recs {
            let rec = rec.map_err(|e| fail(&format!("malformed describe record: {e:?}")))?;
            match rec.tag {
                x::tag::D_DEST_PATH => {
                    dest_paths.push(rec.text().map_err(|_| fail("bad D_DEST_PATH"))?.into());
                }
                x::tag::D_SCOPES_PATH => {
                    scopes_path = Some(rec.text().map_err(|_| fail("bad D_SCOPES_PATH"))?.into());
                }
                _ => {}
            }
        }
        Ok(ExportMeta {
            streams: desc.streams.unwrap_or(0),
            scopes: desc.scopes,
            confirm: methods & x::M_CONFIRM != 0,
            span_records: features & x::FB_SPAN_RECORDS != 0,
            pending_capacity,
            audit,
            first_party: image.first_party,
            dest_paths,
            scopes_path,
        })
    }

    /// `--validate` dry-run check of an export plugin instance.
    pub fn check(
        image: &Image,
        name: &str,
        config: &[u8],
        accept: Accept,
    ) -> Result<Vec<String>, Refusal> {
        let _ = Self::describe_meta(image)?;
        image.check::<x::Marker>(name, config, accept)
    }

    /// Opens an export plugin instance named `name` with JSON `config`.
    pub fn open(
        image: &Image,
        name: &str,
        config: &[u8],
        opening: &Opening,
        accept: Accept,
    ) -> Result<Self, Refusal> {
        let meta = Self::describe_meta(image)?;
        if meta.audit.is_some_and(|b| !xcodec::audit_fits(b, OUT_MAX)) {
            return Err(refused(format!(
                "export plugin `{}` D_AUDIT bounds exceed request buffer limit",
                image.alias
            )));
        }
        let (instance, frozen) = image.open::<x::Marker>(name, config, Some(opening), accept)?;
        let proxy = ExportProxy::bind(instance)
            .ok_or_else(|| refused(format!("plugin `{}` is not an exporter", image.alias)))?;
        let bound = opening.bound(name, frozen).accepting(accept);
        Ok(Self { proxy, meta, bound })
    }

    pub fn meta(&self) -> &ExportMeta {
        &self.meta
    }
    pub fn name(&self) -> &str {
        &self.proxy.instance().name
    }

    fn driver(&self) -> Driver<'_, crate::needs::Bound> {
        let dl = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let c = make_caller(
            self.proxy.instance(),
            KindCode::Export,
            dl,
            CallStack::default(),
        );
        Driver::new(&self.bound, c)
    }

    fn err(&self, what: &str, detail: impl std::fmt::Display) -> Refusal {
        refused(format!("export '{}' {what}: {detail}", self.name()))
    }

    /// Sync pull render (`M_RENDER`): encodes `families` via `xcodec::encode_snapshot`, returns `(content_type, body)`.
    pub fn render(
        &self,
        scope: u32,
        families: &[xcodec::FamilyIn<'_>],
    ) -> Result<(Box<str>, Vec<u8>), Refusal> {
        let mut snap = busbar_plugin_sdk::records::Reply::new();
        xcodec::encode_snapshot(&mut snap, families)
            .map_err(|_| self.err("snapshot", "exceeds buffer limit"))?;
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let ans = self
            .proxy
            .render(&mut buf, scope, snap.as_bytes())
            .map_err(|e| self.err("render fault", format_args!("{e:?}")))?;
        if ans.status != Status::OK {
            return Err(self.err("render answered status", ans.status.0));
        }
        let (ct, body) = xcodec::rendered(ans.records())
            .map_err(|e| self.err("malformed render answer", format_args!("{e:?}")))?;
        Ok((ct.into(), body.to_vec()))
    }

    /// Async batch push (`M_DELIVER`) for telemetry streams.
    pub async fn deliver(
        &self,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: &[&[u8]],
    ) -> Result<DeliverOut, Refusal> {
        let mut req = BufQueues::global().acquire(OUT_MAX);
        xcodec::encode_batch(&mut req, lines)
            .map_err(|_| self.err("batch", "exceeds buffer limit"))?;
        let count = u32::try_from(lines.len()).unwrap_or(u32::MAX);
        let mut driver = self.driver();
        let owned = self
            .proxy
            .deliver(&mut driver, req, stream, delivery, attempt, count)
            .await
            .map_err(|e| self.err("deliver fault", format_args!("{e:?}")))?;
        let ans = owned.answer();
        if ans.status != Status::OK {
            return Err(self.err("deliver answered status", ans.status.0));
        }
        let (accepted, append, custody) = xcodec::decode_delivered(&ans, self.meta.confirm)
            .map_err(|e| self.err("malformed deliver answer", format_args!("{e:?}")))?;
        if let Some((dest, tail)) = append {
            let payload = (!tail.is_empty()).then(|| tail.to_vec());
            return Ok(DeliverOut::Append {
                dest,
                payload,
                accepted,
            });
        }
        Ok(DeliverOut::Ack {
            accepted,
            custody: custody.map(|c| (c.level, c.recheck_s)),
        })
    }

    /// Async acknowledged audit batch push (`M_DELIVER` on `STREAM_AUDIT`).
    pub async fn deliver_audit(
        &self,
        batch: &xcodec::AuditBatch<'_>,
    ) -> Result<AuditDeliverOut, Refusal> {
        let mut req = BufQueues::global().acquire(OUT_MAX);
        xcodec::encode_audit_batch(&mut req, batch)
            .map_err(|_| self.err("audit batch", "exceeds buffer limit"))?;
        let count = u32::try_from(batch.lines.len()).unwrap_or(u32::MAX);
        let mut driver = self.driver();
        let owned = self
            .proxy
            .deliver(&mut driver, req, x::STREAM_AUDIT, 0, 0, count)
            .await
            .map_err(|_| refused("audit deliver call failed"))?;
        let ans = owned.answer();
        if ans.status != Status::OK {
            return Ok(AuditDeliverOut::Retry);
        }
        let exp = batch.acknowledged();
        match xcodec::decode_audit_reply(&ans) {
            Ok(xcodec::AuditReply::Ack(ack)) if ack == exp => Ok(AuditDeliverOut::Durable(ack)),
            Ok(xcodec::AuditReply::Append { dest, tail, ack }) if tail.is_empty() && ack == exp => {
                Ok(AuditDeliverOut::Append { dest, ack })
            }
            Ok(xcodec::AuditReply::Gap(mark)) => Ok(AuditDeliverOut::Gap(mark)),
            Ok(xcodec::AuditReply::NotDurable) => Ok(AuditDeliverOut::Retry),
            _ => Err(self.err("audit", "returned invalid audit reply")),
        }
    }

    /// Async custody recheck (`M_CONFIRM`).
    pub async fn confirm(&self, delivery: u64) -> Result<(u32, u32), Refusal> {
        let mut driver = self.driver();
        let buf = BufQueues::global().acquire(OUT_MAX);
        let owned = self
            .proxy
            .confirm(&mut driver, buf, delivery)
            .await
            .map_err(|e| self.err("confirm fault", format_args!("{e:?}")))?;
        let ans = owned.answer();
        if ans.status != Status::OK {
            return Err(self.err("confirm answered status", ans.status.0));
        }
        let rec = xcodec::decode_confirmed(&ans)
            .map_err(|e| self.err("malformed confirm answer", format_args!("{e:?}")))?;
        Ok((rec.level, rec.recheck_s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::records::{Reply, Writer as _};

    #[test]
    fn a_head_names_its_method_and_target() {
        let mut head = Reply::new();
        head.put_text(generic::H_METHOD, "GET")
            .and_then(|()| head.put_text(generic::H_PATH, "/healthz?x=1"))
            .and_then(|()| head.put_pair(generic::PAIR, "host", b"127.0.0.1"))
            .expect("fits");
        let (method, target) = method_and_target(Records::new(head.as_bytes()));
        assert_eq!((method, target), ("GET", "/healthz?x=1"));
    }
}

#[cfg(test)]
#[path = "kinds_tests.rs"]
mod kinds_tests;
