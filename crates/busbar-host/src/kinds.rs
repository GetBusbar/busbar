// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed host wrappers for Transport, Plane, Auth, Secret, Hook, and Export plugins over the SDK ABI.

use std::sync::Arc;

use crate::errors::Refusal;
use busbar_plugin_sdk::export::{self as x, Proxy as ExportProxy};
use busbar_plugin_sdk::ffi::{KindCode, Status};
use busbar_plugin_sdk::hook::{self as h, Proxy as HookProxy};
use busbar_plugin_sdk::host_side::{
    answer::{DeferredAnswer, OwnedAnswer},
    codec::{
        auth::{self as acodec, auth_req, decode_verify_ok, VerifyRead},
        export as xcodec, hook as hcodec, secret as scodec,
        transport::{
            decode_batch_into, decode_declares, decode_offer, decode_unwalked_batch_into,
            decode_unwalked_emit, decode_unwalked_whole, Call, DecodeUnwalkedErr, TransportBatch,
            TransportOut, WholeSlab,
        },
    },
    driver::Instance,
    needs::Needs,
    scrub, BufQueues, CallStack, Caller, Driver, HostOut,
};
use busbar_plugin_sdk::plane::{self as p, PlaneReq, Target};
use busbar_plugin_sdk::records::{tag as generic, FactRec, FactTextRec, Records, Reply};
use busbar_plugin_sdk::secret::{self as s, Proxy as SecretProxy};
use busbar_plugin_sdk::transport::{self as t, ConnInfo, Proxy, SessionHandle};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_plugin_sdk::versions::{additions_of, Additions};
use busbar_plugin_sdk::{auth as a, fail::refused::R_DENIED, secure::SecureVec, wire::Wire};

use crate::egress::{Accept, Endpoint};
use crate::image::{Image, OUT_MAX, PLUGIN_REFUSED};
pub use crate::instance::Declined;
use crate::needs::Opening;

use busbar_plugin_sdk::host_side::answer::{decode_metrics, MetricObsIn};
pub use busbar_plugin_sdk::host_side::{answer::Answer, codec::auth::AuthIn};
pub use busbar_plugin_sdk::transport::{ROLE_CLIENT, ROLE_SERVER};

impl_one! { fn refused(msg: impl Into<String>) -> Refusal { Refusal::new(PLUGIN_REFUSED, msg.into()) } fn offered<'o>(alias: &str, proxy: &Proxy, call: Result<Answer<'o>, busbar_plugin_sdk::fail::CallError>) -> Option<Answer<'o>> { let why = match call { Ok(a) if a.status == Status::OK => return Some(a), Ok(a) => { let (code, text) = a.fail().unwrap_or((a.fail_error(), "")); if code == busbar_plugin_sdk::fail::refused::R_UNSUPPORTED { return None; } format!("status {} (code={code}) {}", a.status.0, scrub::fail_text(&proxy.instance().scrub, text)) } Err(e) => format!("{e:?}") }; crate::console(2, format_args!("busbar: plugin `{alias}` offer call failed ({why}): no ALPN and no default header lines are taken from it")); None } }

fn describe_kind(image: &Image, kind: KindCode, label: &str) -> Result<Vec<u8>, Refusal> {
    if image.kind != kind {
        return Err(refused(format!(
            "plugin `{}` is not a {label}",
            image.alias
        )));
    }
    image.describe().map_err(|s| {
        refused(format!(
            "plugin `{}` did not describe itself: {}",
            image.alias, s.0
        ))
    })
}

fn check_ok(op: &str, status: Status) -> Result<(), String> {
    (status == Status::OK)
        .then_some(())
        .ok_or_else(|| format!("{op} answered status {}", status.0))
}

fn make_caller<'a>(
    inst: &'a Instance,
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

impl_one! { fn root_caller(inst: &Instance, kind: KindCode, deadline: std::time::Instant) -> Caller<'_> { make_caller(inst, kind, deadline, CallStack::default()) } }

/// Opened transport plugin instance used for listener sessions and upstream dials.
pub struct Transport {
    proxy: Proxy,
    defaults: Vec<(Box<str>, Box<[u8]>)>,
    alpn: Option<Box<str>>,
    messages: bool,
    answer_slab: bool,
    media: (bool, bool),
}

macro_rules! impl_proxy_debug {
    (struct $($ty:ty),* $(,)?) => {
        $(
            impl std::fmt::Debug for $ty {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.debug_struct(stringify!($ty))
                        .field("name", &self.proxy.instance().name)
                        .finish()
                }
            }
        )*
    };
    (tuple $($ty:ty),* $(,)?) => {
        $(
            impl std::fmt::Debug for $ty {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.debug_tuple(stringify!($ty))
                        .field(&self.proxy.instance().name)
                        .finish()
                }
            }
        )*
    };
}

impl_proxy_debug!(struct Transport, Plane, Auth);
impl_proxy_debug!(tuple Secret, Hook, Export);

impl Transport {
    impl_one! {
        /// Runs dry-run `CHECK` for transport `image` with settled `limits` JSON filtered to its schema.
        pub fn check_with(image: &Image, name: &str, settings: &[u8]) -> Result<Vec<String>, Refusal> { let filtered = Self::filter_settings(image, settings); image.check::<t::Marker>(name, &filtered, Accept::default()) }
        fn filter_settings(image: &Image, settings: &[u8]) -> Vec<u8> { if settings.is_empty() || settings == b"{}" { return b"{}".to_vec(); } let Ok(items) = image.describe_cached() else { return b"{}".to_vec(); }; let Some(schema) = Records::new(items).flatten().find(|r| r.tag == busbar_plugin_sdk::records::tag::D_SCHEMA).and_then(|r| r.text().ok()) else { return b"{}".to_vec(); }; let Ok(text) = std::str::from_utf8(settings) else { return b"{}".to_vec(); }; let inner = text.trim().strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(""); let mut kept = Vec::new(); for part in inner.split(',') { let Some((k, v)) = part.split_once(':') else { continue; }; let k_trim = k.trim(); if k_trim.starts_with('"') && k_trim.ends_with('"') && schema.contains(k_trim) { kept.push(format!("{k_trim}:{}", v.trim())); } } if kept.is_empty() { b"{}".to_vec() } else { format!("{{{}}}", kept.join(",")).into_bytes() } }
        #[must_use]
        pub fn messages(&self) -> bool { self.messages }
        /// True when this transport declared `D_ANSWER_SLAB` (core 2.3 flat answers).
        #[must_use]
        pub fn answer_slab(&self) -> bool { self.answer_slab }
        /// Whether this datagram transport declared `D_FLUSH`, and whether `D_PACED`: core sends it no such piece otherwise.
        #[must_use] pub fn media(&self) -> (bool, bool) { self.media }
        fn describe_bytes(image: &Image) -> Option<Vec<u8>> { (image.kind == KindCode::Transport).then(|| image.describe().ok()).flatten() }
        /// The first ALPN id this transport offered on `ROLE_CLIENT`, if any.
        #[must_use]
        pub fn alpn(&self) -> Option<&str> { self.alpn.as_deref() }
        /// The client role's default lines (`accept: */*` for transport-http).
        pub fn defaults(&self) -> impl Iterator<Item = (&str, &[u8])> { self.defaults.iter().map(|(n, v)| (&**n, &**v)) }
        /// The bound SDK transport proxy (for datagram/media sessions).
        pub fn proxy(&self) -> &Proxy { &self.proxy }
        /// Registration keys for a non-datagram client transport declaring `D_PROTOCOL` or `FB_CLIENT`.
        #[must_use]
        pub fn client_protocol_keys(img: &Image, default_listen: Option<&str>) -> Option<Vec<String>> {
            if img.kind != KindCode::Transport { return None; }
            let items = img.describe().ok()?;
            let facts = crate::instance::masks(&items).1;
            if facts & t::FB_DATAGRAM != 0 { return None; }
            let proto = Records::new(&items).flatten().find(|r| r.tag == t::tag::D_PROTOCOL).and_then(|r| r.text().ok().map(str::to_owned));
            let mut keys = select_client_transport(img.kind, facts, proto, &img.alias, &img.former_names, default_listen)?;
            if !img.name.is_empty() && !keys.iter().any(|k| k.eq_ignore_ascii_case(&img.name)) { keys.push(img.name.clone()); }
            Some(keys)
        }
    }

    /// Opens `image` as the transport named `name`, with its default settings.
    pub fn open(image: &Image, name: &str) -> Result<Self, Refusal> {
        Self::open_with(image, name, b"{}")
    }

    /// Opens `image` as the transport named `name`, passing settled `limits` JSON filtered to its schema.
    pub fn open_with(image: &Image, name: &str, settings: &[u8]) -> Result<Self, Refusal> {
        let filtered = Self::filter_settings(image, settings);
        let (instance, _) = image.open::<t::Marker>(name, &filtered, None, Accept::default())?;
        let proxy = Proxy::bind(instance)
            .ok_or_else(|| refused(format!("plugin `{}` is not a transport", image.alias)))?;
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let (mut defaults, mut alpn) = (Vec::new(), None);
        let answer = offered(&image.alias, &proxy, proxy.offer(&mut buf, ROLE_CLIENT));
        if let Some(answer) = answer {
            let offer = decode_offer(&answer, ROLE_CLIENT).map_err(|bad| {
                refused(format!(
                    "plugin `{}` states an invalid offer: {bad:?}",
                    image.alias
                ))
            })?;
            alpn = offer.alpn.into_vec().into_iter().next();
            let lines = offer.defaults.into_vec().into_iter();
            defaults = lines.map(|(n, v)| (n, v.into_boxed_bytes())).collect();
        }
        let additions = additions_of(KindCode::Transport, image.revision);
        let (mut messages, mut answer_slab, mut media) = (false, false, (false, false));
        if let Ok(items) = image.describe() {
            for rec in Records::new(&items).flatten() {
                match rec.tag {
                    t::tag::D_MESSAGES => messages = true,
                    t::tag::D_FLUSH => media.0 = true,
                    t::tag::D_PACED => media.1 = true,
                    t::tag::D_ANSWER_SLAB
                        if !additions.knows(t::tag::D_ANSWER_SLAB)
                            || !rec.body.is_empty()
                            || answer_slab =>
                    {
                        return Err(refused(format!(
                            "plugin `{}`: invalid D_ANSWER_SLAB describe record",
                            image.alias
                        )));
                    }
                    t::tag::D_ANSWER_SLAB => answer_slab = true,
                    _ => {}
                }
            }
        }
        Ok(Self {
            proxy,
            defaults,
            alpn,
            messages,
            answer_slab,
            media,
        })
    }

    /// The `D_SCHEME` scheme names declared by a transport `image`.
    #[must_use]
    pub fn schemes(image: &Image) -> Vec<String> {
        Self::describe_bytes(image).map_or_else(Vec::new, |items| {
            let pairs = Records::new(&items).flatten().map(|r| (r.tag, r.body));
            decode_declares(pairs).map_or_else(
                |_| Vec::new(),
                |d| d.schemes.iter().map(|s| s.scheme.to_string()).collect(),
            )
        })
    }

    /// The `D_UPGRADE_WORD` words declared by a transport `image`.
    #[must_use]
    pub fn upgrade_words(image: &Image) -> Vec<String> {
        Self::describe_bytes(image).map_or_else(Vec::new, |items| {
            if crate::instance::masks(&items).1 & t::FB_DATAGRAM != 0 {
                return Vec::new();
            }
            Records::new(&items)
                .flatten()
                .filter(|r| r.tag == t::tag::D_UPGRADE_WORD)
                .filter_map(|r| r.text().ok().map(str::to_owned))
                .collect()
        })
    }

    /// The `D_PROTOCOL` word declared by a transport `image`, if any.
    #[must_use]
    pub fn protocol(image: &Image) -> Option<String> {
        let items = Self::describe_bytes(image)?;
        Records::new(&items)
            .flatten()
            .find(|r| r.tag == t::tag::D_PROTOCOL)
            .and_then(|r| r.text().ok().map(str::to_owned))
    }
}

pub(crate) fn select_client_transport(
    kind: KindCode,
    facts: u64,
    proto: Option<String>,
    alias: &str,
    former_names: &[String],
    default_listen: Option<&str>,
) -> Option<Vec<String>> {
    if kind != KindCode::Transport
        || facts & t::FB_DATAGRAM != 0
        || (proto.is_none() && (facts & t::FB_CLIENT == 0 || default_listen == Some(alias)))
    {
        return None;
    }
    let mut keys: Vec<String> = Vec::new();
    for k in proto
        .into_iter()
        .chain(std::iter::once(alias.to_owned()))
        .chain(former_names.iter().cloned())
    {
        if !k.is_empty() && !keys.iter().any(|e| e.eq_ignore_ascii_case(&k)) {
            keys.push(k);
        }
    }
    Some(keys)
}

/// What one session answer told the connection, in answer order (borrowed from the answer).
pub enum Event<'a> {
    /// A stream's head: a request (server) or the answer to a dialled stream (client).
    Head {
        stream: u64,
        end: bool,
        head: Records<'a>,
    },
    /// Validated zero-copy `AnswerSlab` stream head (same uniform path for compiled-in and `.so` transports).
    SlabHead {
        stream: u64,
        end: bool,
        slab: busbar_plugin_sdk::slab::ValidatedSlab<'a>,
    },
    /// Coalesced head + first body chunk (+ optional end) delivered in one callback by `ingest_coalesced`.
    Whole {
        stream: u64,
        end: bool,
        head: Records<'a>,
        body: &'a [u8],
    },
    /// Coalesced validated `AnswerSlab` head + first body chunk (+ optional end) delivered by `ingest_coalesced`.
    SlabWhole {
        stream: u64,
        end: bool,
        slab: busbar_plugin_sdk::slab::ValidatedSlab<'a>,
        body: &'a [u8],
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
    Reset(u64, bool),
    /// The stream a dial (`emit` of E_HEAD on stream 0) opened.
    Opened(u64),
    /// UPGRADE: hand this connection to the transport declaring `protocol` (101 committed).
    Upgrade(&'a str),
    /// LEFTOVER: bytes read past the upgraded request's head, for the adopting transport's `begin`.
    Leftover(&'a [u8]),
    /// STREAM_FULL: the stream takes no more emits until it is [`Event::Writable`].
    Full(u64),
    /// STREAM_WRITABLE: the stream takes emits again. Its WIRE_END says so too: nothing of it is left to write.
    Writable(u64),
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
    /// Byte offset in `out` where the first non-empty request-stream (`stream != 0`) wire part begins.
    pub stream_at: Option<usize>,
    /// True when `emit_direct` already wrote at least one byte of a request-stream (`stream != 0`) wire part.
    pub wrote_stream: bool,
}

/// One connection's transport session (either role). Its `Drop` cancels the session (the SDK's handle).
pub struct Session {
    handle: SessionHandle,
    wire: Wire,
    buf: HostOut,
    multiplex: bool,
}

/// What a session is begun on (the transport's `ConnInfo`): its role and CONN_* flags, the two ends (`ip:port`), what
/// TLS agreed (its ALPN; this core leaves `sni` and `cert` empty), and for a connection adopted from an UPGRADE the
/// request's head records and the bytes read past it.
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

/// Largest `HostOut` class kept across idle awaits on a live `Session` (4 KiB, class 0); larger blocks release back to `BufQueues`.
const SESSION_BUF_KEEP: usize = 4 * 1024;

impl_one! {
    fn ensure_buf(buf: &mut HostOut) { if !buf.is_held() { *buf = BufQueues::global().acquire(OUT_MAX); } }
    fn trim_buf(buf: &mut HostOut) { if buf.capacity() > SESSION_BUF_KEEP { *buf = HostOut::default(); } }
    fn finish_call<E: std::fmt::Debug>(res: Result<DeferredAnswer<'_>, E>, who: (&str, &Instance), call: Call<'_>, wire: &mut Wire, out: &mut Vec<u8>, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { let answer = res.map_err(|e| format!("{}: {e:?}", who.0))?; absorb(who, answer, call, wire, out, on) }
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
        let mut wire = Wire::new().with_answer_slab(transport.answer_slab);
        if conn_flags & t::CONN_UPGRADED != 0 {
            wire.adopt(1);
        }
        let (handle, answer) = transport
            .proxy
            .begin_deferred(&mut buf, &conn)
            .map_err(|e| format!("begin: {e:?}"))?;
        let Some(handle) = handle else {
            let code = match answer {
                DeferredAnswer::Walked(a) => a.status.0,
                DeferredAnswer::Unwalked(_) => Status::OK.0,
            };
            return Err(format!("begin answered status {code}"));
        };
        let flow = absorb(
            ("begin", transport.proxy.instance().as_ref()),
            answer,
            Call::Begin,
            &mut wire,
            out,
            on,
        )?;
        trim_buf(&mut buf);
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

    impl_one! {
        /// Whether the session declared `S_MULTIPLEX` (carries multiplexed byte streams).
        #[must_use]
        pub fn multiplex(&self) -> bool { self.multiplex }
        /// The streams whose output has not ended on the wire: still arriving, being answered, or held by the transport.
        #[must_use]
        pub fn open_streams(&self) -> usize { self.wire.open_streams() }
        /// Releases the session's held FFI output buffer back to `BufQueues` while idle.
        pub fn release_buf(&mut self) { self.buf = HostOut::default(); }
        /// Hands the session the bytes read so far that it has not taken (empty = the peer closed).
        pub fn ingest(&mut self, bytes: &[u8], out: &mut Vec<u8>, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { self.ingest_inner(bytes, out, false, on) }
        /// Coalescing counterpart of [`Self::ingest`]: folds adjacent `StreamHead`/`SlabHead` + `StreamBody` (+ `StreamEnd`)
        /// for the same stream into a single [`Event::Whole`] / [`Event::SlabWhole`] so single-ask planes receive the whole response in one call.
        pub fn ingest_coalesced(&mut self, bytes: &[u8], out: &mut Vec<u8>, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { self.ingest_inner(bytes, out, true, on) }
        fn ingest_inner(&mut self, bytes: &[u8], out: &mut Vec<u8>, coalesce: bool, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { let input = u32::try_from(bytes.len()).map_err(|_| "input over 4 GiB".to_owned())?; ensure_buf(&mut self.buf); let answer = self.handle.ingest_deferred(&mut self.buf, bytes).map_err(|e| format!("ingest: {e:?}"))?; let res = absorb_inner(("ingest", self.handle.instance().as_ref()), answer, Call::Ingest { input }, &mut self.wire, out, coalesce, on); trim_buf(&mut self.buf); let flow = res?; self.multiplex |= flow.multiplex; Ok(flow) }
        /// Releases HTTP/2 flow-control credit (`E_CONSUMED`) on a multiplexed session; a failed call closes the connection.
        pub fn consumed(&mut self, stream: u64, credit: u64, out: &mut Vec<u8>) -> Flow { if !self.multiplex || credit == 0 { return Flow::default(); } ensure_buf(&mut self.buf); let res = finish_call(self.handle.emit_deferred(&mut self.buf, stream, t::E_CONSUMED, 0, credit, &[]), ("emit", self.handle.instance().as_ref()), Call::Emit { piece: t::E_CONSUMED, stream, head: &[] }, &mut self.wire, out, &mut |_| {}); trim_buf(&mut self.buf); res.unwrap_or(Flow { close: true, ..Flow::default() }) }
        /// The WAKE_AT time passed: the session's `timer` (its answer is as `ingest`'s: parts, events, CLOSE).
        pub fn timer(&mut self, out: &mut Vec<u8>, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { ensure_buf(&mut self.buf); let res = finish_call(self.handle.timer_deferred(&mut self.buf), ("timer", self.handle.instance().as_ref()), Call::Timer, &mut self.wire, out, on); trim_buf(&mut self.buf); res }
        /// Sends `pieces` (a set of E_HEAD, E_BODY, E_TRAILERS, E_END, in that order, one entry of `parts` each) on
        /// `stream` (0 with E_HEAD dials a new stream on a client session: [`Event::Opened`] names it). `arg` is
        /// E_BODY's MSG_* flags, else E_HEAD's SH_* flags.
        pub fn emit(&mut self, stream: u64, pieces: u32, arg: u32, parts: &[&[u8]], out: &mut Vec<u8>, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { let mut views = [Bytes::EMPTY; 4]; for (view, part) in views.iter_mut().zip(parts) { *view = Bytes::new(part); } let views = views.get(..parts.len().min(4)).unwrap_or_default(); let head: &[u8] = if pieces & t::E_HEAD != 0 { parts.first().copied().unwrap_or_default() } else { &[] }; let body = if pieces & t::E_BODY != 0 { parts.get(usize::from(pieces & t::E_HEAD != 0)).map_or(0, |b| b.len()) } else { 0 }; self.wire.asked(stream, pieces, u64::try_from(body).unwrap_or(u64::MAX), &[]); ensure_buf(&mut self.buf); let res = finish_call(self.handle.emit_deferred(&mut self.buf, stream, pieces, arg, 0, views), ("emit", self.handle.instance().as_ref()), Call::Emit { piece: pieces, stream, head }, &mut self.wire, out, on); trim_buf(&mut self.buf); res }
        /// Synchronous cleartext vectored write path (an HTTP/1 answer, any cleartext upstream, h2c too): attempts `write_slices` directly from the borrowed `HostOut`
        /// `WirePart` slices when `out` is empty, copying only unwritten remainder bytes into wiped `out`.
        /// The mask `write_slices` is given has one bit per slice, set where the slice is `WIRE_PAYLOAD`.
        pub fn emit_direct<W: FnOnce(&[std::io::IoSlice<'_>], u8) -> Result<usize, String>>(&mut self, stream: u64, pieces: u32, arg: u32, parts: &[&[u8]], out: &mut Vec<u8>, write_slices: W, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { let mut views = [Bytes::EMPTY; 4]; for (view, part) in views.iter_mut().zip(parts) { *view = Bytes::new(part); } let views = views.get(..parts.len().min(4)).unwrap_or_default(); let head: &[u8] = if pieces & t::E_HEAD != 0 { parts.first().copied().unwrap_or_default() } else { &[] }; let body = if pieces & t::E_BODY != 0 { parts.get(usize::from(pieces & t::E_HEAD != 0)).map_or(0, |b| b.len()) } else { 0 }; self.wire.asked(stream, pieces, u64::try_from(body).unwrap_or(u64::MAX), &[]); ensure_buf(&mut self.buf); let res = self.handle.emit_deferred(&mut self.buf, stream, pieces, arg, 0, views).map_err(|e| format!("emit: {e:?}")).and_then(|ans| absorb_direct(("emit", self.handle.instance().as_ref()), ans, Call::Emit { piece: pieces, stream, head }, &mut self.wire, out, write_slices, on)); trim_buf(&mut self.buf); res }
    }
}

thread_local! {
    static NEXT_BODY_HAS_END: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl_one! {
    struct ResetBodyEnd(bool);
    impl Drop for ResetBodyEnd { fn drop(&mut self) { NEXT_BODY_HAS_END.with(|c| c.set(self.0)); } }
    pub(crate) fn wipe_bytes(s: &mut [u8]) { s.fill(0); zeroize::optimization_barrier(&*s); }
    pub(crate) fn clear_wiped(v: &mut Vec<u8>) { wipe_bytes(v); v.clear(); }
    pub(crate) fn append_wiped(v: &mut Vec<u8>, src: &[u8]) { if src.is_empty() { return; } let old = v.len(); let end = old.saturating_add(src.len()); if src.len() > v.capacity() - old { let mut next = vec![0u8; end.max(v.capacity().saturating_mul(2))]; busbar_plugin_sdk::secure::copy_bytes(&mut next[..old], v); busbar_plugin_sdk::secure::copy_bytes(&mut next[old..end], src); next.truncate(end); wipe_bytes(v); *v = next; } else { v.resize(end, 0); busbar_plugin_sdk::secure::copy_bytes(&mut v[old..end], src); } }
    /// Inside an `Event::Body` callback from [`Session::ingest`], true when the immediately following
    /// item in the validated [`busbar_plugin_sdk::host_side::codec::transport::TransportBatch`] is
    /// `Event::End` for the same stream.
    #[must_use]
    pub fn body_followed_by_end() -> bool { NEXT_BODY_HAS_END.with(std::cell::Cell::get) }
    fn answer_refused((op, inst): (&str, &Instance), err: DecodeUnwalkedErr) -> String { match err { DecodeUnwalkedErr::Envelope(r) => format!("{op}: {:?}", inst.charge(r)), DecodeUnwalkedErr::Transport(b) => format!("the transport's answer is refused: {b:?}") } }
    fn decode_deferred_into<'o>(who: (&str, &Instance), answer: DeferredAnswer<'o>, call: Call<'_>, wire: &mut Wire, batch: &mut TransportBatch<'o>) -> Result<(), String> { match answer { DeferredAnswer::Walked(ans) => { check_ok(who.0, ans.status)?; decode_batch_into(ans.records(), call, wire, batch).map_err(|bad| format!("the transport's answer is refused: {bad:?}")) } DeferredAnswer::Unwalked(unwalked) => decode_unwalked_batch_into(unwalked, call, wire, batch).map_err(|err| answer_refused(who, err)) } }
}

impl_one! {
    fn deliver_slab_head<'o>(stream: u64, end: bool, slab: busbar_plugin_sdk::slab::ValidatedSlab<'o>, coalesce: bool, batch: Option<&mut TransportBatch<'o>>, on: &mut dyn FnMut(Event<'_>)) { if coalesce && !end { if let Some(batch) = batch { if matches!(batch.peek(), Some(TransportOut::StreamBody { stream: s, flags: 0, .. }) if *s == stream) { if let Some(TransportOut::StreamBody { bytes, .. }) = batch.next() { let whole_end = matches!(batch.peek(), Some(TransportOut::StreamEnd(s)) if *s == stream); if whole_end { let _ = batch.next(); } on(Event::SlabWhole { stream, end: whole_end, slab, body: bytes }); return; } } } } on(Event::SlabHead { stream, end, slab }); }
    /// Hands over the one whole message of a sole slab: the events, in order, that the batch walk of [`absorb_inner`]
    /// gives for the same answer. `body_followed_by_end` holds for the body alone, never for the end after it.
    fn deliver_whole(WholeSlab { taken, stream, slab, body }: WholeSlab<'_>, coalesce: bool, on: &mut dyn FnMut(Event<'_>)) -> Flow { if coalesce { on(Event::SlabWhole { stream, end: true, slab, body }); } else { on(Event::SlabHead { stream, end: false, slab }); { let _reset = ResetBodyEnd(NEXT_BODY_HAS_END.with(|c| c.replace(!body.is_empty()))); on(Event::Body { stream, flags: 0, bytes: body }); } on(Event::End(stream)); } Flow { taken: usize::try_from(taken).unwrap_or(usize::MAX), ..Flow::default() } }
    /// Reads one deferred answer in a single pass: the bytes to write go to `out`, the stream events to `on`.
    fn absorb(who: (&str, &Instance), answer: DeferredAnswer<'_>, call: Call<'_>, wire: &mut Wire, out: &mut Vec<u8>, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { absorb_inner(who, answer, call, wire, out, false, on) }
    fn absorb_inner(who: (&str, &Instance), answer: DeferredAnswer<'_>, call: Call<'_>, wire: &mut Wire, out: &mut Vec<u8>, coalesce: bool, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { if let DeferredAnswer::Unwalked(unwalked) = &answer { if let Some(whole) = decode_unwalked_whole(unwalked, call, wire).map_err(|err| answer_refused(who, err))? { return Ok(deliver_whole(whole, coalesce, on)); } } let mut batch = TransportBatch::empty(); decode_deferred_into(who, answer, call, wire, &mut batch)?; let mut flow = Flow::default(); while let Some(item) = batch.next() { match item { TransportOut::Session { multiplex, .. } => flow.multiplex = multiplex, TransportOut::WirePart { stream, bytes, .. } => { if stream != 0 && !bytes.is_empty() { flow.stream_at.get_or_insert(out.len()); } append_wiped(out, bytes); } TransportOut::WireEnd { stream, how, .. } => { flow.close |= how == t::END_SHUTDOWN; on(Event::Writable(stream)); } TransportOut::StreamFull(stream) => on(Event::Full(stream)), TransportOut::StreamWritable(stream) => on(Event::Writable(stream)), TransportOut::Close { .. } => flow.close = true, TransportOut::NoNewStreams => flow.no_new = true, TransportOut::WakeAt(at) => flow.wake = Some(at), TransportOut::Taken(n) => flow.taken = usize::try_from(n).unwrap_or(usize::MAX), TransportOut::StreamHead { stream, end_stream: end, head } => { if coalesce && !end && matches!(batch.peek(), Some(TransportOut::StreamBody { stream: s, flags: 0, .. }) if *s == stream) { if let Some(TransportOut::StreamBody { bytes, .. }) = batch.next() { let whole_end = matches!(batch.peek(), Some(TransportOut::StreamEnd(s)) if *s == stream); if whole_end { let _ = batch.next(); } on(Event::Whole { stream, end: whole_end, head, body: bytes }); continue; } } on(Event::Head { stream, end, head }); } TransportOut::SlabHead { stream, end_stream: end, slab } => deliver_slab_head(stream, end, slab, coalesce, Some(&mut batch), on), TransportOut::StreamBody { stream, flags, bytes } => { let next_end = flags == 0 && !bytes.is_empty() && matches!(batch.peek(), Some(TransportOut::StreamEnd(s)) if *s == stream); let _reset = ResetBodyEnd(NEXT_BODY_HAS_END.with(|c| c.replace(next_end))); on(Event::Body { stream, flags, bytes }); } TransportOut::StreamTrailers { stream, pairs } => on(Event::Trailers { stream, pairs }), TransportOut::StreamEnd(stream) => on(Event::End(stream)), TransportOut::StreamReset { stream, not_processed, .. } => on(Event::Reset(stream, not_processed)), TransportOut::StreamOpened(stream) => on(Event::Opened(stream)), TransportOut::Upgrade { protocol } => on(Event::Upgrade(protocol)), TransportOut::Leftover(bytes) => on(Event::Leftover(bytes)), _ => {} } } Ok(flow) }
}

impl_one! {
    fn absorb_direct<W: FnOnce(&[std::io::IoSlice<'_>], u8) -> Result<usize, String>>(who: (&str, &Instance), answer: DeferredAnswer<'_>, call: Call<'_>, wire: &mut Wire, out: &mut Vec<u8>, write_slices: W, on: &mut dyn FnMut(Event<'_>)) -> Result<Flow, String> { let (mut flow, mut parts, mut nparts, mut direct, mut public, mut direct_len, mut direct_stream_at) = (Flow::default(), [&[][..]; 8], 0usize, out.is_empty(), 0u8, 0usize, None::<usize>); if let DeferredAnswer::Unwalked(unwalked) = &answer { if let Some(emit) = decode_unwalked_emit(unwalked, call, wire).map_err(|err| answer_refused(who, err))? { use busbar_plugin_sdk::slab::part_cls; for part in emit.slab.parts() { match part.cls { part_cls::WIRE_CONTROL | part_cls::WIRE_PAYLOAD => { let (payload, bytes) = (part.cls == part_cls::WIRE_PAYLOAD, emit.slab.bytes_span(part.bytes)); if direct && nparts < parts.len() { if part.stream != 0 { direct_stream_at.get_or_insert(direct_len); } parts[nparts] = bytes; public |= u8::from(payload) << nparts; nparts += 1; direct_len += bytes.len(); } else { if direct { if let Some(at) = direct_stream_at { flow.stream_at.get_or_insert(out.len() + at); } for p in &parts[..nparts] { append_wiped(out, p); } nparts = 0; direct = false; }; if part.stream != 0 { flow.stream_at.get_or_insert(out.len()); } append_wiped(out, bytes); } } part_cls::WIRE_END => flow.close |= part.bytes.off == t::END_SHUTDOWN, part_cls::STREAM_OPENED => on(Event::Opened(part.stream)), _ => {} } } if direct && nparts > 0 { let mut iov = [std::io::IoSlice::new(&[]); 8]; for (dst, &src) in iov[..nparts].iter_mut().zip(&parts[..nparts]) { *dst = std::io::IoSlice::new(src); } let written = write_slices(&iov[..nparts], public)?; if let Some(k) = direct_stream_at { if written > k { flow.wrote_stream = true; } else { flow.stream_at = Some(k - written); } } let mut skip = written; for &p in &parts[..nparts] { if skip >= p.len() { skip -= p.len(); } else { append_wiped(out, &p[skip..]); skip = 0; } } } return Ok(flow); } } let mut batch = TransportBatch::empty(); decode_deferred_into(who, answer, call, wire, &mut batch)?; for item in batch { match item { TransportOut::Session { multiplex, .. } => flow.multiplex = multiplex, TransportOut::WirePart { stream, payload, bytes } if !bytes.is_empty() => if direct && nparts < parts.len() { if stream != 0 { direct_stream_at.get_or_insert(direct_len); } parts[nparts] = bytes; public |= u8::from(payload) << nparts; nparts += 1; direct_len += bytes.len(); } else { if direct { if let Some(at) = direct_stream_at { flow.stream_at.get_or_insert(out.len() + at); } for p in &parts[..nparts] { append_wiped(out, p); } nparts = 0; direct = false; }; if stream != 0 { flow.stream_at.get_or_insert(out.len()); } append_wiped(out, bytes); }, TransportOut::WirePart { .. } => {} TransportOut::WireEnd { how, .. } => flow.close |= how == t::END_SHUTDOWN, TransportOut::Close { .. } => flow.close = true, TransportOut::NoNewStreams => flow.no_new = true, TransportOut::WakeAt(at) => flow.wake = Some(at), TransportOut::Taken(n) => flow.taken = usize::try_from(n).unwrap_or(usize::MAX), TransportOut::StreamHead { stream, end_stream: end, head } => on(Event::Head { stream, end, head }), TransportOut::SlabHead { stream, end_stream: end, slab } => deliver_slab_head(stream, end, slab, false, None, on), TransportOut::StreamBody { stream, flags, bytes } => on(Event::Body { stream, flags, bytes }), TransportOut::StreamTrailers { stream, pairs } => on(Event::Trailers { stream, pairs }), TransportOut::StreamEnd(stream) => on(Event::End(stream)), TransportOut::StreamReset { stream, not_processed, .. } => on(Event::Reset(stream, not_processed)), TransportOut::StreamOpened(stream) => on(Event::Opened(stream)), TransportOut::Upgrade { protocol } => on(Event::Upgrade(protocol)), TransportOut::Leftover(bytes) => on(Event::Leftover(bytes)), _ => {} } }; if direct && nparts > 0 { let mut iov = [std::io::IoSlice::new(&[]); 8]; for (dst, &src) in iov[..nparts].iter_mut().zip(&parts[..nparts]) { *dst = std::io::IoSlice::new(src); } let written = write_slices(&iov[..nparts], public)?; if let Some(k) = direct_stream_at { if written > k { flow.wrote_stream = true; } else { flow.stream_at = Some(k - written); } } let mut skip = written; for &p in &parts[..nparts] { if skip >= p.len() { skip -= p.len(); } else { append_wiped(out, &p[skip..]); skip = 0; } } } Ok(flow) }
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
    single_ask: bool,
    answer_slab: bool,
    verify_manifest: bool,
    /// The operator CAs its settings name, by the `$trust` handle the plane states for each.
    pub trusts: Arc<std::collections::HashMap<u32, crate::tls::Trust>>,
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
        let describe = describe_kind(image, KindCode::Plane, "plane")?;
        let additions = additions_of(KindCode::Plane, image.revision);
        let (mut want_keys, mut project_keys, mut label_facts) =
            (Vec::new(), Vec::new(), Vec::new());
        let (
            mut content_type,
            mut output_content_type,
            mut single_ask,
            mut answer_slab,
            mut verify_manifest,
        ) = (None, None, false, false, false);
        for rec in Records::new(&describe).flatten() {
            match rec.tag {
                p::tag::D_SINGLE_ASK => {
                    if !additions.knows(p::tag::D_SINGLE_ASK)
                        || !rec.body.is_empty()
                        || std::mem::replace(&mut single_ask, true)
                    {
                        return Err(refused(format!(
                            "plugin `{}`: invalid D_SINGLE_ASK describe record",
                            image.alias
                        )));
                    }
                }
                p::tag::D_ANSWER_SLAB => {
                    if !additions.knows(p::tag::D_ANSWER_SLAB)
                        || !rec.body.is_empty()
                        || std::mem::replace(&mut answer_slab, true)
                    {
                        return Err(refused(format!(
                            "plugin `{}`: invalid D_ANSWER_SLAB describe record",
                            image.alias
                        )));
                    }
                }
                p::tag::D_WANT_KEY => want_keys.extend(rec.text().ok().map(Box::from)),
                p::tag::D_PROJECT_KEY => project_keys.extend(rec.text().ok().map(Box::from)),
                p::tag::D_CONTENT_TYPE => {
                    content_type = rec.text().ok().map(Box::from).or(content_type)
                }
                p::tag::D_OUTPUT_CONTENT_TYPE => {
                    output_content_type = rec.text().ok().map(Box::from).or(output_content_type)
                }
                p::tag::D_FACT_KEY => {
                    if let Ok((decl, tail)) = rec.pod_tail::<p::KeyDeclRec>() {
                        if decl.flags & p::FK_LABEL != 0 {
                            if let Some(text) =
                                std::str::from_utf8(tail).ok().filter(|t| !t.is_empty())
                            {
                                label_facts.push((decl.key, Box::from(text)));
                            }
                        }
                    }
                }
                busbar_plugin_sdk::records::tag::D_FACTS => {
                    verify_manifest |= rec
                        .pod::<busbar_plugin_sdk::records::U64Rec>()
                        .is_ok_and(|b| b.value & p::FB_VERIFY_MANIFEST != 0);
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
            single_ask,
            answer_slab,
            verify_manifest,
            trusts: opening.map_or_else(Arc::default, |o| Arc::new(o.trust_handles.clone())),
        }))
    }

    impl_one! {
        /// Runs dry-run `CHECK` for plane `image`.
        pub fn check(image: &Image, name: &str, settings: &[u8], accept: Accept) -> Result<Vec<String>, Refusal> { image.check::<p::Marker>(name, settings, accept) }
        pub fn describe(&self) -> Records<'_> { Records::new(&self.describe) }
        pub fn additions(&self) -> Additions { self.additions }
        pub fn want_keys(&self) -> &[Box<str>] { &self.want_keys }
        #[must_use] pub fn project_keys(&self) -> &[Box<str>] { &self.project_keys }
        #[must_use] pub fn content_type(&self) -> Option<&str> { self.content_type.as_deref() }
        #[must_use] pub fn output_content_type(&self) -> Option<&str> { self.output_content_type.as_deref() }
        #[must_use] pub fn label_facts(&self) -> &[(u32, Box<str>)] { &self.label_facts }
        /// True when this plane declared `D_SINGLE_ASK` (supports `RQ_INLINE_TARGET` and coalesced `P_HEAD | P_BODY`).
        #[must_use] pub fn single_ask(&self) -> bool { self.single_ask }
        /// True when this plane declared `D_ANSWER_SLAB` (core 2.3 flat answers).
        #[must_use] pub fn answer_slab(&self) -> bool { self.answer_slab }
        /// True when this plane declared `FB_VERIFY_MANIFEST` in `D_FACTS`.
        #[must_use] pub fn verify_manifest(&self) -> bool { self.verify_manifest }
        /// Updates the process-wide plane output buffer cap when `limits.request_body_max_bytes` exceeds the default.
        pub fn set_out_cap(max_body: Option<usize>) { let cap = max_body.map_or(PLANE_OUT_MAX, |b| b.saturating_add(OUT_MAX).max(PLANE_OUT_MAX)); PLANE_OUT_CAP.store(cap, std::sync::atomic::Ordering::Release); }
        pub fn buffer() -> HostOut { BufQueues::global().acquire(PLANE_OUT_CAP.load(std::sync::atomic::Ordering::Acquire)) }
    }
}

const PLANE_OUT_MAX: usize = crate::carriers::BODY_MAX + OUT_MAX;
static PLANE_OUT_CAP: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(PLANE_OUT_MAX);

macro_rules! plane_fwd {
    ($($(#[$m:meta])* fn $f:ident<$o:lifetime>(&self $(, $a:ident: $t:ty)*) -> $r:ty;)*) => {
        $($(#[$m])* pub fn $f<$o>(&self, buf: &$o mut HostOut $(, $a: $t)*) -> Result<$r, String> {
            if !buf.is_held() {
                *buf = Self::buffer();
            }
            self.proxy.$f(buf $(, $a)*).map_err(|e| format!("{}: {e:?}", stringify!($f)))
        })*
    };
    (sess $($(#[$m:meta])* fn $f:ident<$o:lifetime>($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $($(#[$m])* pub fn $f<$o>(session: &mut p::SessionHandle, buf: &$o mut HostOut $(, $a: $t)*) -> Result<$r, String> {
            if !buf.is_held() {
                *buf = Self::buffer();
            }
            session.$f(buf $(, $a)*).map_err(|e| format!("{}: {e:?}", stringify!($f)))
        })*
    };
}

impl Plane {
    impl_one! {
        /// True when the plane's `describe()` declares at least one `ROUTE_UPGRADE` route.
        #[must_use]
        pub fn has_upgrade_routes(&self) -> bool { self.describe().flatten().any(|r| r.tag == p::tag::D_ROUTE && r.pod_tail::<p::RouteRec>().is_ok_and(|(rec, _)| rec.flags & p::ROUTE_UPGRADE != 0)) }
        /// True when the plane's `describe()` declares at least one `D_ROUTE_MEDIA` route.
        #[must_use]
        pub fn has_media_routes(&self) -> bool { self.describe().flatten().any(|r| r.tag == p::tag::D_ROUTE_MEDIA) }
    }

    plane_fwd! {
        /// `request`: opens the request's session (none when the plane answered without one).
        fn request<'o>(&self, req: &PlaneReq<'_>, body: &[u8]) -> (Option<p::SessionHandle>, Answer<'o>);
        fn request_deferred<'o>(&self, req: &PlaneReq<'_>, body: &[u8]) -> (Option<p::SessionHandle>, DeferredAnswer<'o>);
        /// `probe` (FB_PROBES): opens one health probe of `target`'s member; its answer states the probe request.
        fn probe<'o>(&self, target: &Target<'_>) -> (Option<p::SessionHandle>, Answer<'o>);
        /// `render` (sessionless): a core decision in the client's protocol, `what` RENDER_REFUSAL (arg = one REFUSAL)
        /// or RENDER_CATALOG (arg = CAT_MEMBER*).
        fn render<'o>(&self, req: &PlaneReq<'_>, what: u32, arg: &[u8]) -> Answer<'o>;
        fn render_deferred<'o>(&self, req: &PlaneReq<'_>, what: u32, arg: &[u8]) -> DeferredAnswer<'o>;
        /// `demux`: pure routing of one inbound channel message.
        fn demux<'o>(&self, key: &str, msg: &[u8]) -> Answer<'o>;
    }
    plane_fwd! { sess
        /// `upstream`: encodes exchange 0 of one attempt.
        fn upstream<'o>(target: &Target<'_>) -> Answer<'o>;
        fn upstream_deferred<'o>(target: &Target<'_>) -> DeferredAnswer<'o>;
        /// `rewrite`: hands a hook's rewritten conversation/content document back to the plane.
        fn rewrite<'o>(conversation: &[u8]) -> Answer<'o>;
        /// `channel`: prepares a stdio command channel on a session.
        fn channel<'o>(target: &Target<'_>) -> Answer<'o>;
    }

    impl_one! {
        /// `piece`: bytes or core events for exchange 0.
        pub fn piece<'o>(session: &mut p::SessionHandle, buf: &'o mut HostOut, from: u32, flags: u32, bytes: &[u8]) -> Result<Answer<'o>, String> { Self::piece_on(session, buf, from, 0, flags, bytes) }
        /// `piece`: bytes or core events for `exchange` (exchange 0, or one the plane's UP_NEW opened).
        pub fn piece_on<'o>(session: &mut p::SessionHandle, buf: &'o mut HostOut, from: u32, exchange: u32, flags: u32, bytes: &[u8]) -> Result<Answer<'o>, String> { if !buf.is_held() { *buf = Self::buffer(); } session.piece(buf, from, exchange, flags, bytes).map_err(|e| format!("piece: {e:?}")) }
        pub fn piece_deferred<'o>(session: &mut p::SessionHandle, buf: &'o mut HostOut, from: u32, flags: u32, bytes: &[u8]) -> Result<DeferredAnswer<'o>, String> { Self::piece_on_deferred(session, buf, from, 0, flags, bytes) }
        pub fn piece_on_deferred<'o>(session: &mut p::SessionHandle, buf: &'o mut HostOut, from: u32, exchange: u32, flags: u32, bytes: &[u8]) -> Result<DeferredAnswer<'o>, String> { if !buf.is_held() { *buf = Self::buffer(); } session.piece_deferred(buf, from, exchange, flags, bytes).map_err(|e| format!("piece: {e:?}")) }
        pub fn end_deferred(session: p::SessionHandle, buf: &mut HostOut) -> Result<DeferredAnswer<'_>, String> { if !buf.is_held() { *buf = Self::buffer(); } session.end_deferred(buf).map_err(|e| format!("end: {e:?}")) }
        pub fn charge_fault(&self, reason: busbar_plugin_sdk::fail::FaultReason) -> String { format!("the plane's answer is refused: {:?}", self.proxy.instance().charge(reason)) }
        /// Method bitmask declared by this plane image (`M_*` bits).
        pub fn methods(&self) -> u64 { self.proxy.instance().methods }
        /// `end`: the request is over; the session is consumed.
        pub fn end(session: p::SessionHandle, buf: &mut HostOut) -> Result<Answer<'_>, String> { if !buf.is_held() { *buf = Self::buffer(); } session.end(buf).map_err(|e| format!("end: {e:?}")) }
    }

    /// `admin(ADMIN_TICK)`: the plane's periodic tick (every D_TICK_S it states): the PUSHes it answers
    /// (ttl_s, nested), read by `codec::plane::read_tick` before any is acted on.
    pub async fn admin_tick(&self) -> Result<Vec<(u64, SecureVec)>, String> {
        let owned = self.admin(p::ADMIN_TICK, &[]).await?;
        let answer = owned.answer();
        check_ok("tick", answer.status)?;
        let tick = busbar_plugin_sdk::host_side::codec::plane::read_tick(answer.records().rest());
        let tick = tick.map_err(|e| format!("tick: {e:?}"))?;
        Ok(tick
            .pushes()
            .map(|(ttl_s, raw)| (ttl_s, SecureVec::from(raw)))
            .collect())
    }

    /// `admin`: cold administrative call (`ADMIN_TICK`, `ADMIN_CARRIER_END`).
    pub async fn admin(&self, op: u32, arg: &[u8]) -> Result<OwnedAnswer, String> {
        let req = BufQueues::global()
            .acquire_with(OUT_MAX, arg)
            .map_err(|_| format!("admin({op}): arg exceeds buffer limit"))?;
        let dl = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let caller = root_caller(self.proxy.instance(), KindCode::Plane, dl);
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
        facts: Facts,
    },
    /// The credential names a key the instance has not fetched (KEYS_STALE): core refreshes it once and asks again.
    KeysStale,
    /// No credential this instance reads was presented (REFUSED NOT_MINE): the chain goes on.
    NotMine,
    /// A credential it reads was presented and refused (BAD_CREDENTIAL, EXPIRED, SECURITY_CHECK, or a
    /// core-issued lookup this core does not serve): terminal for the chain.
    Rejected,
    /// Structured HTTP challenge refusal (`CHALLENGE_STATUS` in `400..=499 | 503`, validated headers, optional body).
    Challenge(acodec::ChallengeRefusal),
    /// The instance could not judge (FAILED, a fault, a broken answer): the chain fails closed.
    Unavailable(String),
}

/// Result of an `FB_SETTLE` post-response settlement callback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettleOutcome {
    /// Settlement succeeded; attach these validated response headers onto the client response.
    Fields(Vec<(Box<str>, Vec<u8>)>),
    /// Settlement returned a fail-closed structured challenge override.
    Challenge(acodec::ChallengeRefusal),
    /// Settlement failed or faulted (fail closed).
    Unavailable(String),
}

/// The verdict facts of an identity: VF_AUDIENCE, VF_BOUND, VF_LIVE_UNTIL (epoch seconds), STRIP header names,
/// optional validated response headers (`RSP_FIELD*`), and optional opaque settlement context (`SETTLE_CTX`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub audience: Option<String>,
    pub bound: bool,
    pub live_until: Option<u64>,
    pub strips: Vec<String>,
    pub rsp_fields: Vec<(Box<str>, Vec<u8>)>,
    pub settle_ctx: Option<Vec<u8>>,
}

/// One `verify` call's answer: a verdict, or the id of the core-issued credential it wants looked up.
enum Once {
    Verdict(Verdict),
    Wanted(Box<str>),
}

/// The route method bit (`METHOD_*`) a request method names; 0 for one no route states.
fn route_method_bit(method: &str) -> u32 {
    use busbar_plugin_sdk::codes::route as r;
    const BITS: [(&str, u32); 9] = [
        ("GET", r::METHOD_GET),
        ("HEAD", r::METHOD_HEAD),
        ("POST", r::METHOD_POST),
        ("PUT", r::METHOD_PUT),
        ("PATCH", r::METHOD_PATCH),
        ("DELETE", r::METHOD_DELETE),
        ("OPTIONS", r::METHOD_OPTIONS),
        ("CONNECT", r::METHOD_CONNECT),
        ("TRACE", r::METHOD_TRACE),
    ];
    BITS.iter()
        .find_map(|&(m, b)| (m == method).then_some(b))
        .unwrap_or(0)
}

/// Opened auth plugin instance (`verify`, `verify_io`, `settle`, `refresh`, `outbound`, `login`, `frame`).
pub struct Auth {
    proxy: a::Proxy,
    issued: Option<(Box<str>, acodec::IssuedShape)>,
    granted: bool,
    needs_body: bool,
    body_max: Option<u64>,
    has_verify: bool,
    has_verify_io: bool,
    has_settle: bool,
    facts: u64,
    frozen: Box<[Endpoint]>,
    bound: Option<crate::needs::Bound>,
    responder: Option<u32>,
    carriers: Vec<String>,
    /// Epoch seconds of last `refresh` call (rate-limits `KEYS_STALE` refreshes).
    pub refreshed_at: std::sync::atomic::AtomicU64,
    /// Epoch seconds when the next scheduled background refresh is due (`0` = not scheduled).
    pub next_refresh_at: std::sync::atomic::AtomicU64,
    /// The last `KEYS_STALE` refresh, shared by its waiters: `None` while it is in flight, then whether it landed.
    pub refresh_flight: std::sync::Mutex<Option<tokio::sync::watch::Receiver<Option<bool>>>>,
}

impl Auth {
    impl_one! {
        /// Runs dry-run `CHECK` for an outbound auth binding, scrubbing `secrets` from refusal text.
        pub fn check(image: &Image, name: &str, config: &[u8], secrets: &[&[u8]], accept: Accept) -> Result<(), Declined> { image.dry_run::<a::Marker>(name, config, secrets, accept) }
        /// Runs `CHECK` and a probe `open` + `close` for an outbound auth binding.
        pub fn probe(image: &Image, name: &str, config: &[u8], opening: &Opening, secrets: &[&[u8]], accept: Accept) -> Result<(), Declined> { image.probe::<a::Marker>(name, config, opening, secrets, accept) }
        /// Opens `image` as auth instance `name`.
        pub fn open(image: &Image, name: &str, settings: &[u8], opening: Option<&Opening>, accept: Accept) -> Result<Arc<Self>, Refusal> { Self::open_granted(image, name, settings, &[], opening, accept) }
        /// Runs dry-run `CHECK` for an identity-provider auth instance (`--validate`).
        pub fn validate(image: &Image, name: &str, settings: &[u8], accept: Accept) -> Result<Vec<String>, Refusal> { image.check::<a::Marker>(name, settings, accept) }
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
        let describe = describe_kind(image, KindCode::Auth, "auth plugin")?;
        let issued = acodec::decode_issued_shape(Records::new(&describe)).map_err(|bad| {
            refused(format!(
                "plugin `{}` declares an issued credential it cannot shape: {bad:?}",
                image.alias
            ))
        })?;
        let responder = acodec::decode_responder(
            Records::new(&describe),
            busbar_plugin_sdk::codes::route::METHOD_ANY,
        )
        .map_err(|bad| {
            refused(format!(
                "plugin `{}` declares an invalid D_RESPONDER: {bad:?}",
                image.alias
            ))
        })?;
        let carriers = acodec::decode_carriers(Records::new(&describe)).map_err(|bad| {
            refused(format!(
                "plugin `{}` declares an invalid D_CARRIER: {bad:?}",
                image.alias
            ))
        })?;
        let header = carriers
            .iter()
            .filter(|c| c.place == acodec::CarrierPlace::Header);
        let (methods, facts) = image.masks();
        let (has_verify, has_verify_io, has_settle) = (
            methods & a::M_VERIFY != 0,
            methods & a::M_VERIFY_IO != 0,
            facts & a::FB_SETTLE != 0,
        );
        if has_settle && !has_verify_io {
            return Err(refused(format!(
                "plugin `{}` declares FB_SETTLE without M_VERIFY_IO",
                image.alias
            )));
        }
        let needs_body = facts & a::FB_NEEDS_BODY != 0;
        let body_max = acodec::decode_body_max(Records::new(&describe), facts);
        let body_max = body_max.map_err(|bad| {
            refused(format!(
                "plugin `{}` declares an invalid D_BODY_MAX: {bad:?}",
                image.alias
            ))
        })?;
        let granted = issued
            .as_ref()
            .is_some_and(|(kind, _)| kinds.iter().any(|g| **g == **kind));
        let (instance, frozen) = image.open::<a::Marker>(name, settings, opening, accept)?;
        let bound = opening.map(|o| o.bound(name, frozen.clone()).accepting(accept));
        let proxy = a::Proxy::bind(instance)
            .ok_or_else(|| refused(format!("plugin `{}` is not an auth plugin", image.alias)))?;
        let next_refresh_at = if bound.is_some() && methods & a::M_REFRESH != 0 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
                .saturating_add(3600)
        } else {
            0
        };
        Ok(Arc::new(Self {
            proxy,
            issued,
            granted,
            needs_body,
            body_max,
            has_verify,
            has_verify_io,
            has_settle,
            facts,
            frozen,
            bound,
            responder,
            carriers: header.map(|c| c.field.to_string()).collect(),
            refreshed_at: std::sync::atomic::AtomicU64::new(0),
            next_refresh_at: std::sync::atomic::AtomicU64::new(next_refresh_at),
            refresh_flight: std::sync::Mutex::new(None),
        }))
    }

    impl_one! {
        /// The route method bits on which this auth image may answer `RSP_STATUS`, when it declares `D_RESPONDER`.
        #[must_use]
        pub fn responder(&self) -> Option<u32> { self.responder }
        /// Whether this auth instance verifies synchronously via `M_VERIFY` (vs async `M_VERIFY_IO`).
        #[must_use]
        pub fn is_sync_verify(&self) -> bool { self.has_verify }
        /// Whether this auth instance declares `M_VERIFY_IO`.
        #[must_use]
        pub fn has_verify_io(&self) -> bool { self.has_verify_io }
        /// Whether this auth instance declares `FB_SETTLE` post-response settlement.
        #[must_use]
        pub fn has_settle(&self) -> bool { self.has_settle }
        /// The header names its D_CARRIERs declare (withheld from planes and upstreams, and from responders).
        pub fn carriers(&self) -> &[String] { &self.carriers }
        /// The image's declared fact bits (`FB_*`).
        #[must_use]
        pub fn facts(&self) -> u64 { self.facts }
        /// The endpoints its CHECK froze.
        pub fn frozen(&self) -> &[Endpoint] { &self.frozen }
        /// The issued kind the operator granted it, when it holds one.
        pub fn granted_kind(&self) -> Option<&str> { self.issued.as_ref().filter(|_| self.granted).map(|(kind, _)| &**kind) }
        /// Masks `value` (bound to secret handle `handle`) in everything the instance logs or fails with.
        pub fn masking(&self, handle: u32, value: &[u8]) { self.proxy.instance().scrub.register(handle, &[value]); }
        /// `refresh` (cold, on KEYS_STALE) using this instance's bound NEED handler (or deny-all `Host` if none).
        pub async fn refresh_bound(&self, deadline: std::time::Instant) -> Result<Option<u64>, u32> { match &self.bound { Some(b) => self.refresh(b, deadline).await, None => self.refresh(&crate::needs::Host, deadline).await } }
    }

    /// `verify` (sync, pure compute) of one request head: `headers` are the head's lines as received. An ISSUED_WANTED
    /// answer is served once, and only for an instance granted its issued kind: `lookup(kind, id)` is the credential's
    /// secret (empty when no live credential has that id), handed back on a second call; anything else refuses.
    pub fn verify(&self, asked: &AuthIn<'_>, lookup: &dyn Fn(&str, &str) -> SecureVec) -> Verdict {
        let mut secret = SecureVec::new();
        let mut flags = 0;
        loop {
            let verdict = self.verify_once(asked, &secret, flags);
            secret.clear();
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

    /// Calls a responder image (`D_RESPONDER`) on one request head.
    pub fn respond(&self, asked: &AuthIn<'_>) -> Result<Option<acodec::Responded>, String> {
        let Some(mask) = self.responder else {
            return Ok(None);
        };
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        let lent = AuthIn {
            body: &[],
            ..*asked
        };
        let answer = self
            .proxy
            .verify(&mut buf, &auth_req(&lent, &[], 0))
            .map_err(|e| format!("respond: {e:?}"))?;
        if answer.status == Status::REFUSED {
            return if answer.fail().is_some_and(|(c, _)| c == a::NOT_MINE) {
                Ok(None)
            } else {
                Err("responder refused without NOT_MINE".into())
            };
        }
        if answer.status != Status::OK {
            return Err(format!("responder answered status {}", answer.status.0));
        }
        acodec::decode_respond_ok(answer.records(), mask & route_method_bit(asked.method) != 0)
            .map(Some)
            .map_err(|bad| format!("responder answer is refused: {bad:?}"))
    }

    fn decode_verify_answer(answer: &Answer<'_>, over: bool) -> Once {
        if answer.status == Status::REFUSED {
            return Once::Verdict(match answer.fail() {
                Some((code, _)) if code == a::NOT_MINE => Verdict::NotMine,
                Some((code, _)) if code == a::KEYS_STALE => Verdict::KeysStale,
                _ => Verdict::Rejected,
            });
        }
        if answer.status != Status::OK {
            let why = format!("verify answered status {}", answer.status.0);
            return Once::Verdict(Verdict::Unavailable(why));
        }
        // The instance never saw a body over its D_BODY_MAX, so what it accepted does not cover the request.
        if over {
            return Once::Verdict(Verdict::Rejected);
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
                let audience = recs().filter(|rec| rec.tag == generic::FACT_TEXT);
                let audience = audience.filter_map(|rec| rec.pod_tail::<FactTextRec>().ok());
                let mut audience = audience.filter(|(f, _)| f.key == a::VF_AUDIENCE);
                let facts = Facts {
                    audience: audience
                        .find_map(|(_, v)| std::str::from_utf8(v).ok().map(str::to_owned)),
                    bound: identity.bound,
                    live_until: identity.live_until_s,
                    strips: recs()
                        .filter(|rec| rec.tag == a::tag::STRIP)
                        .filter_map(|rec| rec.text().ok().map(str::to_owned))
                        .collect(),
                    rsp_fields: identity.rsp_fields,
                    settle_ctx: identity.settle_ctx.map(|s| s.to_vec()),
                };
                match subject {
                    Some(subject) if !subject.is_empty() => Verdict::Identity {
                        subject,
                        groups,
                        replay,
                        facts,
                    },
                    _ => Verdict::Unavailable("verify named no subject".to_owned()),
                }
            }
            // A core-issued credential lookup: served by `verify` / `verify_async`, at most once.
            Ok(VerifyRead::IssuedWanted(id)) => return Once::Wanted(id),
            Ok(VerifyRead::Challenge(ch)) => Verdict::Challenge(ch),
            Err(bad) => Verdict::Unavailable(format!("verify's answer is refused: {bad:?}")),
        })
    }

    fn verify_once(&self, asked: &AuthIn<'_>, issued: &[u8], flags: u32) -> Once {
        if self.responder.is_some() {
            return Once::Verdict(Verdict::NotMine);
        }
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        // The body is lent only to an instance that reads it (FB_NEEDS_BODY), and only within D_BODY_MAX if stated.
        let len = u64::try_from(asked.body.len()).unwrap_or(u64::MAX);
        let over = self.needs_body && self.body_max.is_some_and(|max| len > max);
        let body = if self.needs_body && !over {
            asked.body
        } else {
            &[][..]
        };
        let lent = AuthIn { body, ..*asked };
        let req = auth_req(&lent, issued, flags);
        let answer = match self.proxy.verify(&mut buf, &req) {
            Ok(answer) => answer,
            Err(error) => return Once::Verdict(Verdict::Unavailable(format!("verify: {error:?}"))),
        };
        Self::decode_verify_answer(&answer, over)
    }

    impl_one! {
        /// Async inbound verification supporting both sync `M_VERIFY` (fast path) and I/O-capable `M_VERIFY_IO`.
        pub async fn verify_async(&self, asked: &AuthIn<'_>, lookup: &dyn Fn(&str, &str) -> SecureVec, deadline: std::time::Instant) -> Verdict { if self.has_verify { return self.verify(asked, lookup); } else if !self.has_verify_io || self.responder.is_some() { return Verdict::NotMine; } let (mut secret, mut looked_up) = (SecureVec::new(), false); loop { let issued = looked_up.then_some(secret.as_slice()); let once = self.verify_io_once(asked, issued, deadline).await; secret.clear(); match once { Once::Wanted(id) => match self.granted_kind().filter(|_| !looked_up) { Some(kind) => { secret = lookup(kind, &id); looked_up = true; } None => return Verdict::Rejected }, Once::Verdict(verdict) => return verdict } } }
        async fn verify_io_once(&self, asked: &AuthIn<'_>, issued: Option<&[u8]>, deadline: std::time::Instant) -> Once { let len = u64::try_from(asked.body.len()).unwrap_or(u64::MAX); let over = self.needs_body && self.body_max.is_some_and(|max| len > max); let lent = AuthIn { body: if self.needs_body && !over { asked.body } else { &[] }, ..*asked }; let mut req = BufQueues::global().acquire(OUT_MAX); if acodec::encode_verify_io(&mut req, &lent, issued).is_err() { return Once::Verdict(Verdict::Unavailable("verify_io request exceeds buffer limit".to_owned())); } let owned = match &self.bound { Some(bound) => { let mut driver = self.auth_driver(bound, deadline); self.proxy.verify_io(&mut driver, req).await } None => { let mut driver = self.auth_driver(&crate::needs::Host, deadline); self.proxy.verify_io(&mut driver, req).await } }; match owned { Ok(owned) => Self::decode_verify_answer(&owned.answer(), over), Err(error) => Once::Verdict(Verdict::Unavailable(format!("verify_io: {error:?}"))) } }
        /// Invokes the `FB_SETTLE` post-response settlement callback over `M_VERIFY_IO`.
        pub async fn settle_bound(&self, status: u16, headers: &[Pair<'_>], subject: &str, context: &[u8], deadline: std::time::Instant) -> SettleOutcome { if !self.has_settle || !self.has_verify_io { return SettleOutcome::Fields(Vec::new()); } let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()); let settle_in = acodec::SettleIn { status, subject, context, headers, now_s }; let mut req = BufQueues::global().acquire(OUT_MAX); if acodec::encode_settle(&mut req, &settle_in).is_err() { return SettleOutcome::Unavailable("settle request exceeds buffer limit".to_owned()); } let owned = match &self.bound { Some(bound) => { let mut driver = self.auth_driver(bound, deadline); self.proxy.verify_io(&mut driver, req).await } None => { let mut driver = self.auth_driver(&crate::needs::Host, deadline); self.proxy.verify_io(&mut driver, req).await } }; let owned = match owned { Ok(o) => o, Err(e) => return SettleOutcome::Unavailable(format!("settle: {e:?}")) }; let answer = owned.answer(); if answer.status != Status::OK { return SettleOutcome::Unavailable(format!("settle answered status {}", answer.status.0)); } match acodec::decode_settle_ok(answer.records()) { Ok(acodec::SettleRead::Fields(fields)) => SettleOutcome::Fields(fields), Ok(acodec::SettleRead::Challenge(ch)) => SettleOutcome::Challenge(ch), Err(bad) => SettleOutcome::Unavailable(format!("settle answer refused: {bad:?}")) } }
    }

    /// `refresh` (cold, on KEYS_STALE): re-fetches the instance's keys; its F_NEXT_REFRESH_S when it states one.
    pub async fn refresh<N: Needs>(
        &self,
        needs: &N,
        deadline: std::time::Instant,
    ) -> Result<Option<u64>, u32> {
        let mut driver = self.auth_driver(needs, deadline);
        let owned = self
            .proxy
            .refresh(&mut driver, BufQueues::global().acquire(OUT_MAX))
            .await;
        Self::finish_auth(owned, |r| {
            let mut facts = r
                .flatten()
                .filter_map(|r| r.pod::<FactRec>().ok().filter(|_| r.tag == generic::FACT));
            Ok::<_, ()>(
                facts
                    .find(|f| f.key == a::F_NEXT_REFRESH_S)
                    .map(|f| f.value),
            )
        })
    }

    fn auth_driver<'a, N: Needs>(
        &'a self,
        needs: &'a N,
        deadline: std::time::Instant,
    ) -> Driver<'a, N> {
        let caller = root_caller(self.proxy.instance(), KindCode::Auth, deadline);
        Driver::new(needs, caller)
    }

    impl_one! {
        /// The credential lines of one upstream request (`outbound`).
        pub async fn outbound<N: Needs>(&self, needs: &N, target: (&str, &str), min_valid_s: u32, deadline: std::time::Instant) -> Result<acodec::OutboundAnswer, u32> { self.outbound_for_scoped(needs, target, (&[], None), None, min_valid_s, false, deadline).await }
        /// Like [`Self::outbound`], forwarding an optional plane-stated `UP_SCOPE`.
        pub async fn outbound_scoped<N: Needs>(&self, needs: &N, target: (&str, &str), scope: Option<&str>, min_valid_s: u32, deadline: std::time::Instant) -> Result<acodec::OutboundAnswer, u32> { self.outbound_for_scoped(needs, target, (&[], None), scope, min_valid_s, false, deadline).await }
    }

    impl_one! {
        async fn outbound_raw<N: Needs>(&self, needs: &N, (method, url): (&str, &str), (lines, body_sha256, caller_grant): (&[Pair<'_>], Option<[u8; 32]>, Option<&[u8]>), (min_valid_s, framed, scope): (u32, bool, Option<&str>), challenge: Option<(u16, &[Pair<'_>])>, deadline: std::time::Instant) -> Result<acodec::OutboundAnswer, u32> { let (challenge_status, challenge_headers) = challenge.map_or((None, &[][..]), |(st, hdrs)| (Some(st), hdrs)); let asked = acodec::UpstreamIn { method, url, headers: acodec::Head::Pairs(lines), body_sha256, caller_cred: &[], scope, caller_grant, min_valid_s, framed, challenge_status, challenge_headers }; let mut req = BufQueues::global().acquire(OUT_MAX); acodec::encode_outbound(&mut req, &asked).map_err(|_| R_DENIED)?; let mut driver = self.auth_driver(needs, deadline); let owned = self.proxy.outbound(&mut driver, req).await; Self::finish_auth(owned, |r| acodec::decode_outbound(r, framed)) }
    }

    fn finish_auth<T, E, F>(
        owned: Result<OwnedAnswer, F>,
        decode: impl FnOnce(Records<'_>) -> Result<T, E>,
    ) -> Result<T, u32> {
        let owned = owned.map_err(|_| R_DENIED)?;
        let answer = owned.answer();
        if answer.status != Status::OK {
            return Err(answer.fail().map_or(R_DENIED, |(code, _)| code));
        }
        decode(answer.records()).map_err(|_| R_DENIED)
    }

    impl_one! {
        /// [`Self::outbound`] for one request: its head's lines and, for a style that signs the body, the body's
        /// SHA-256 (a request-signing scheme signs over them), forwarding an optional plane-stated `UP_SCOPE`.
        pub async fn outbound_for_scoped<N: Needs>(&self, needs: &N, target: (&str, &str), (lines, body_sha256): (&[Pair<'_>], Option<[u8; 32]>), scope: Option<&str>, min_valid_s: u32, framed: bool, deadline: std::time::Instant) -> Result<acodec::OutboundAnswer, u32> { self.outbound_raw(needs, target, (lines, body_sha256, None), (min_valid_s, framed, scope), None, deadline).await }
        /// Outbound challenge retry: passes upstream challenge status (`O_CHALLENGE_STATUS`) and challenge headers (`O_CHALLENGE*`).
        pub async fn outbound_challenge_for_scoped<N: Needs>(&self, needs: &N, target: (&str, &str), (lines, body_sha256): (&[Pair<'_>], Option<[u8; 32]>), scope: Option<&str>, challenge: (u16, &[Pair<'_>]), deadline: std::time::Instant) -> Result<acodec::OutboundAnswer, u32> { self.outbound_raw(needs, target, (lines, body_sha256, None), (0, false, scope), Some(challenge), deadline).await }
    }

    /// `frame` (auth `M_FRAME`): wrap one message of a held open-body stream under `chain`.
    pub async fn frame<N: Needs>(
        &self,
        needs: &N,
        chain: &[u8],
        payload: &[u8],
        last: bool,
        deadline: std::time::Instant,
    ) -> Result<acodec::FrameOut, u32> {
        let mut req = BufQueues::global().acquire(OUT_MAX);
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let frame_in = acodec::FrameIn {
            chain,
            payload,
            last,
            now_s,
        };
        acodec::encode_frame(&mut req, &frame_in).map_err(|_| R_DENIED)?;
        let mut driver = self.auth_driver(needs, deadline);
        let owned = self.proxy.frame(&mut driver, req).await;
        Self::finish_auth(owned, |r| acodec::decode_frame(r, payload.len()))
    }

    impl_one! {
        /// `outbound` presenting a caller connection's stored grant (`O_CALLER_GRANT`), forwarding an optional
        /// plane-stated `UP_SCOPE`.
        pub async fn outbound_grant_scoped<N: Needs>(&self, needs: &N, target: (&str, &str), grant: &[u8], scope: Option<&str>, min_valid_s: u32, deadline: std::time::Instant) -> Result<acodec::OutboundAnswer, u32> { self.outbound_raw(needs, target, (&[], None, Some(grant)), (min_valid_s, false, scope), None, deadline).await }
    }

    /// `login` (`LOGIN_BEGIN` / `LOGIN_COMPLETE`), returning the decoded `LoginRead` or the refusal code.
    pub async fn login<N: Needs>(
        &self,
        needs: &N,
        step: u32,
        connect: bool,
        input: &acodec::LoginIn<'_>,
        deadline: std::time::Instant,
    ) -> Result<acodec::LoginRead, u32> {
        let mut req = BufQueues::global().acquire(OUT_MAX);
        acodec::encode_login(&mut req, input).map_err(|_| R_DENIED)?;
        let mut driver = self.auth_driver(needs, deadline);
        let owned = self.proxy.login(&mut driver, req, step).await;
        Self::finish_auth(owned, |r| acodec::decode_login(step, connect, r))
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
        let items = describe_kind(image, KindCode::Secret, "secret source")?;
        let sugars = scodec::decode_sugars(Records::new(&items))
            .map_err(|e| fail(&format!("invalid D_SUGAR: {e:?}")))?;
        let resolves_offline = scodec::decode_resolves_offline(Records::new(&items))
            .map_err(|e| fail(&format!("invalid D_RESOLVES_OFFLINE: {e:?}")))?;
        if resolves_offline && !image.bundled {
            return Err(fail(
                "describe.resolves_offline: only compiled-in secret images may declare D_RESOLVES_OFFLINE",
            ));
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
        let bound = opening.bound(name, frozen).accepting(accept);
        Ok(Self { proxy, meta, bound })
    }

    impl_one! {
        /// `--validate` dry-run check of a secret plugin instance.
        pub fn check(image: &Image, name: &str, config: &[u8], accept: Accept) -> Result<Vec<String>, Refusal> { let _ = Self::describe_meta(image)?; image.check::<s::Marker>(name, config, accept) }
        pub fn meta(&self) -> &SecretMeta { &self.meta }
        pub fn name(&self) -> &str { &self.proxy.instance().name }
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
                    let text = scrub::fail_text(&inst.scrub, text);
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
    pub rewrite: Option<SecureVec>,
    /// Validated response headers (`RSP_HEADER*`) emitted alongside `VERB_REJECT`.
    pub headers: Vec<(Box<str>, Vec<u8>)>,
}

/// One `D_METRIC` a hook image declares (`kind`: `MX_*`; `keys` are its label keys, in order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookMetric {
    pub id: u32,
    pub kind: u32,
    pub name: String,
    pub help: String,
    pub keys: Vec<String>,
}

/// Where a hook instance's `METRIC` observations are recorded.
pub trait MetricSink: Send + Sync {
    fn record(&self, seen: MetricObsIn<'_>);
}

/// Decoded describe metadata for a `KindCode::Hook` image.
#[derive(Clone, Debug)]
pub struct HookMeta {
    pub points: u32,
    pub metrics: Vec<HookMetric>,
    pub words: Vec<Box<str>>,
    pub revision: u32,
    pub is_io: bool,
}

/// An opened `KindCode::Hook` plugin instance (sync `M_ON` or async `M_ON_IO`).
pub struct Hook {
    proxy: HookProxy,
    meta: HookMeta,
    bound: Arc<crate::needs::Bound>,
    metrics: Option<Arc<dyn MetricSink>>,
}

impl Hook {
    /// Decodes `D_POINTS`, `D_WORD`, `D_METRIC` and `D_METHODS` (`M_ON_IO`).
    pub fn describe_meta(image: &Image) -> Result<HookMeta, Refusal> {
        let alias = &image.alias;
        let fail = |why: &str| refused(format!("hook plugin `{alias}` describe refused: {why}"));
        let items = describe_kind(image, KindCode::Hook, "hook")?;
        let words = hcodec::decode_words(Records::new(&items))
            .map_err(|e| fail(&format!("invalid D_WORD: {e:?}")))?;
        let (mut points, mut metrics) = (0u32, Vec::new());
        for rec in Records::new(&items) {
            let rec = rec.map_err(|e| fail(&format!("malformed describe record: {e:?}")))?;
            if rec.tag == h::tag::D_POINTS {
                let p = rec
                    .pod::<h::Points>()
                    .map_err(|_| fail("malformed D_POINTS"))?;
                points |= p.mask;
            } else if rec.tag == generic::D_METRIC {
                let declared = Self::metric_decl(&rec, &metrics);
                metrics.push(declared.ok_or_else(|| fail("invalid D_METRIC"))?);
            }
        }
        let (methods, _) = image.masks();
        Ok(HookMeta {
            points,
            metrics,
            words,
            revision: image.revision,
            is_io: methods & h::M_ON_IO != 0,
        })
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
        let bound = Arc::new(opening.bound(name, frozen).accepting(accept));
        Ok(Self {
            proxy,
            meta,
            bound,
            metrics: None,
        })
    }

    impl_one! {
        /// `--validate` dry-run check of a hook instance.
        pub fn check(image: &Image, name: &str, config: &[u8], accept: Accept) -> Result<Vec<String>, Refusal> { let _ = Self::describe_meta(image)?; image.check::<h::Marker>(name, config, accept) }
        pub fn meta(&self) -> &HookMeta { &self.meta }
        /// Records this instance's `METRIC` observations into `sink`.
        #[must_use]
        pub fn recording(mut self, sink: Option<Arc<dyn MetricSink>>) -> Self { self.metrics = sink; self }
        /// A `D_METRIC` item: names `[a-z_][a-z0-9_]{0,63}` outside core's `busbar_` families, at most 8 distinct label keys (`kind` and `instance` are core's), each id and name once.
        fn metric_decl(rec: &busbar_plugin_sdk::records::Rec<'_>, seen: &[HookMetric]) -> Option<HookMetric> { let word = |s: &str| s.len() <= 64 && s.starts_with(|c: char| c == '_' || c.is_ascii_lowercase()) && s.bytes().all(|b| b == b'_' || b.is_ascii_lowercase() || b.is_ascii_digit()); let (decl, tail) = rec.pod_tail::<busbar_plugin_sdk::records::MetricDecl>().ok()?; let mut texts = Records::new(tail).map(|r| r.ok().filter(|r| r.tag == generic::TEXT).and_then(|r| r.text().ok().map(str::to_owned))); let (name, help) = (texts.next()??, texts.next()??); let keys = texts.collect::<Option<Vec<String>>>()?; let keys_ok = keys.len() <= 8 && keys.iter().enumerate().all(|(n, k)| word(k) && k != "kind" && k != "instance" && !keys[..n].contains(k)); ((1..=3).contains(&decl.kind) && word(&name) && !name.starts_with("busbar_") && keys_ok && seen.iter().all(|m| m.id != decl.id && m.name != name)).then_some(HookMetric { id: decl.id, kind: decl.kind, name, help, keys }) }
        pub fn name(&self) -> &str { &self.proxy.instance().name }
    }

    impl_one! {
        /// The verdict of an OK answer, after its `METRIC` records reach the instance's sink (a malformed one faults the call). At `POINT_NOTIFY` only the metrics are read.
        fn decode_outcome(&self, point: u32, answer: &Answer<'_>) -> Result<HookOutcome, String> { Self::decode_outcome_for(&self.proxy, self.metrics.as_deref(), point, answer) }
        fn decode_outcome_for(proxy: &HookProxy, metrics: Option<&dyn MetricSink>, point: u32, answer: &Answer<'_>) -> Result<HookOutcome, String> {
            let inst = proxy.instance();
            let scrub_text = |s: &str| scrub::fail_text(&inst.scrub, s).into_owned();
            if answer.status != Status::OK { let msg = answer.fail().map_or_else(|| format!("status {}", answer.status.0), |(_, t)| scrub_text(t)); return Err(format!("hook '{}' failed: {msg}", inst.name)); }
            let record = || decode_metrics(answer, &mut |seen| if let Some(sink) = metrics { sink.record(seen); }).map_err(|e| format!("hook '{}' malformed metric: {e:?}", inst.name));
            if point == h::POINT_NOTIFY { record()?; return Ok(HookOutcome { verb: h::VERB_ABSTAIN, ..HookOutcome::default() }); }
            let (v, _) = hcodec::decode_verdict(answer.records()).map_err(|e| format!("hook '{}' malformed verdict: {e:?}", inst.name))?;
            record()?;
            let reject_status = (v.verb == h::VERB_REJECT).then(|| v.reject_status.filter(|s| (400..=599).contains(s)).unwrap_or(403));
            let headers = v.headers.into_iter().map(|(n, val)| (Box::from(n), val.to_vec())).collect();
            Ok(HookOutcome { verb: v.verb, reject_status, order: v.order, restrict: v.restrict, message: v.message.map(scrub_text), rewrite: v.rewrite, headers })
        }
        async fn call_sync_blocking(&self, point: u32, view_bytes: &[u8]) -> Result<HookOutcome, String> { if view_bytes.len() <= 64 * 1024 { return self.call_sync(point, view_bytes); } let Ok(rt) = tokio::runtime::Handle::try_current() else { return self.call_sync(point, view_bytes); }; let (inst, metrics, view) = (Arc::clone(self.proxy.instance()), self.metrics.clone(), SecureVec::from(view_bytes)); rt.spawn_blocking(move || { let proxy = HookProxy::bind(inst).ok_or_else(|| "hook proxy unavailable".to_owned())?; let mut buf = Plane::buffer(); let answer = proxy.on(&mut buf, point, &view).map_err(|e| format!("hook '{}' on() fault: {e:?}", proxy.instance().name))?; Self::decode_outcome_for(&proxy, metrics.as_deref(), point, &answer) }).await.map_err(|e| format!("hook blocking task failed: {e}"))? }
        /// Zero-spawn sync hot-path call (`M_ON`).
        pub fn call_sync(&self, point: u32, view_bytes: &[u8]) -> Result<HookOutcome, String> { let mut buf = Plane::buffer(); let answer = self.proxy.on(&mut buf, point, view_bytes).map_err(|e| format!("hook '{}' on() fault: {e:?}", self.proxy.instance().name))?; self.decode_outcome(point, &answer) }
        /// Calls `M_ON` synchronously when `!is_io`, or `M_ON_IO` asynchronously with `timeout`.
        pub async fn call(&self, point: u32, view_bytes: &[u8], timeout: std::time::Duration) -> Result<HookOutcome, String> { self.call_with_child(point, view_bytes, timeout, None).await }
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
            return self.call_sync_blocking(point, view_bytes).await;
        }
        let inst = self.proxy.instance();
        let caller = root_caller(inst, KindCode::Hook, std::time::Instant::now() + timeout);
        let mut req = Plane::buffer();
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

/// Structured failure from an `Export::deliver` call, preserving plugin diagnostics and retry hints.
#[derive(Clone, Debug)]
pub struct DeliverFail {
    pub refused: bool,
    pub limit: bool,
    pub retry_after_s: Option<u64>,
    pub detail: String,
}

impl std::fmt::Display for DeliverFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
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

impl Export {
    /// Decodes `D_STREAMS`, `D_SCOPE`, `D_DELIVERY`, `D_AUDIT`, `D_DEST_PATH`, `D_SCOPES_PATH`.
    pub fn describe_meta(image: &Image) -> Result<ExportMeta, Refusal> {
        let alias = &image.alias;
        let fail = |why: &str| refused(format!("export plugin `{alias}` describe refused: {why}"));
        let items = describe_kind(image, KindCode::Export, "exporter")?;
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

    impl_one! {
        /// `--validate` dry-run check of an export plugin instance.
        pub fn check(image: &Image, name: &str, config: &[u8], accept: Accept) -> Result<Vec<String>, Refusal> { let _ = Self::describe_meta(image)?; image.check::<x::Marker>(name, config, accept) }
        pub fn meta(&self) -> &ExportMeta { &self.meta }
        pub fn name(&self) -> &str { &self.proxy.instance().name }
        fn err(&self, what: &str, detail: impl std::fmt::Display) -> Refusal { refused(format!("export '{}' {what}: {detail}", self.name())) } fn failed(&self, what: &str, ans: &Answer<'_>) -> Refusal { let (code, text) = ans.fail().map_or((ans.fail_error(), std::borrow::Cow::Borrowed("")), |(c, t)| (c, scrub::fail_text(&self.proxy.instance().scrub, t))); self.err(what, format_args!("status {} (code={code}) {text}", ans.status.0)) }
    }

    fn driver(&self) -> Driver<'_, crate::needs::Bound> {
        let dl = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let c = root_caller(self.proxy.instance(), KindCode::Export, dl);
        Driver::new(&self.bound, c)
    }

    /// Sync pull render (`M_RENDER`): encodes `families` via `xcodec::encode_snapshot`, returns `(content_type, body)`.
    pub fn render(
        &self,
        scope: u32,
        families: &[xcodec::FamilyIn<'_>],
    ) -> Result<(Box<str>, Vec<u8>), Refusal> {
        const RENDER_OUT_MAX: usize = 16 * 1024 * 1024;
        let mut snap = Reply::new();
        xcodec::encode_snapshot(&mut snap, families)
            .map_err(|_| self.err("snapshot", "exceeds buffer limit"))?;
        let mut buf = BufQueues::global().acquire(RENDER_OUT_MAX);
        let ans = self
            .proxy
            .render(&mut buf, scope, snap.as_bytes())
            .map_err(|e| self.err("render fault", format_args!("{e:?}")))?;
        if ans.status != Status::OK {
            return Err(self.failed("render answered", &ans));
        }
        let (ct, body) = xcodec::rendered(ans.records())
            .map_err(|e| self.err("malformed render answer", format_args!("{e:?}")))?;
        Ok((ct.into(), body.to_vec()))
    }

    impl_one! {
        /// Async batch push (`M_DELIVER`) for telemetry streams.
        pub async fn deliver(&self, stream: u32, delivery: u64, attempt: u32, lines: &[&[u8]]) -> Result<DeliverOut, DeliverFail> { let mut req = BufQueues::global().acquire(OUT_MAX); xcodec::encode_batch(&mut req, lines).map_err(|_| DeliverFail { refused: true, limit: true, retry_after_s: None, detail: format!("export '{}' batch: exceeds buffer limit", self.name()) })?; let count = u32::try_from(lines.len()).unwrap_or(u32::MAX); let mut driver = self.driver(); let owned = self.proxy.deliver(&mut driver, req, stream, delivery, attempt, count).await.map_err(|e| DeliverFail { refused: false, limit: false, retry_after_s: None, detail: format!("export '{}' deliver fault: {e:?}", self.name()) })?; let ans = owned.answer(); if ans.status != Status::OK { let refused = ans.status == Status::REFUSED; let retry_after_s = ans.fail_fact(busbar_plugin_sdk::fail::fact::FACT_RETRY_AFTER_S); let fail_code = ans.fail_error(); let (code, text) = ans.fail().map_or((0, std::borrow::Cow::Borrowed("")), |(c, t)| (c, scrub::fail_text(&self.proxy.instance().scrub, t))); let limit = fail_code == busbar_plugin_sdk::fail::failed::F_LIMIT || code == busbar_plugin_sdk::fail::failed::F_LIMIT; let detail = if !text.is_empty() { format!("export '{}' deliver answered status {} (code={code}, err={fail_code}): {text}", self.name(), ans.status.0) } else if code != 0 || fail_code != 0 { format!("export '{}' deliver answered status {} (code={code}, err={fail_code})", self.name(), ans.status.0) } else { format!("export '{}' deliver answered status: {}", self.name(), ans.status.0) }; return Err(DeliverFail { refused, limit, retry_after_s, detail }); } let (accepted, append, custody) = xcodec::decode_delivered(&ans, self.meta.confirm).map_err(|e| DeliverFail { refused: false, limit: false, retry_after_s: None, detail: format!("export '{}' malformed deliver answer: {e:?}", self.name()) })?; if let Some((dest, tail)) = append { let payload = (!tail.is_empty()).then(|| tail.to_vec()); return Ok(DeliverOut::Append { dest, payload, accepted }); } Ok(DeliverOut::Ack { accepted, custody: custody.map(|c| (c.level, c.recheck_s)) }) }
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
            .map_err(|e| self.err("audit deliver fault", format_args!("{e:?}")))?;
        let ans = owned.answer();
        if ans.status != Status::OK {
            return Err(self.failed("audit deliver answered", &ans));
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

    #[test]
    fn session_trim_buf_releases_oversized_host_out_and_reacquires_class0() {
        let mut buf = BufQueues::global().acquire(OUT_MAX);
        assert_eq!(buf.capacity(), SESSION_BUF_KEEP);
        trim_buf(&mut buf);
        assert!(buf.is_held(), "class-0 HostOut stays held across calls");
        let big = vec![0xABu8; SESSION_BUF_KEEP * 2];
        buf.put_bytes(&big).expect("HostOut grows to next class");
        assert!(buf.capacity() > SESSION_BUF_KEEP);
        trim_buf(&mut buf);
        assert!(
            !buf.is_held() && buf.capacity() == 0,
            "oversized HostOut must release back to BufQueues when idle"
        );
        ensure_buf(&mut buf);
        assert!(buf.is_held());
        assert_eq!(buf.capacity(), SESSION_BUF_KEEP);
    }
}

#[cfg(test)]
#[path = "kinds_tests.rs"]
mod kinds_tests;
