// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The transport adapter: `TransportPort` over the transport kind's `Proxy` (IF §11.3, §8.7, §8.8).
//!
//! Every method is one sync proxy call on the thread's `syncout`, decoded straight into `TransportOut` items
//! while the answer buffer is live (no copy). An answer is checked whole before the sink sees any item, so a
//! malformed answer reaches the sink with nothing: the adapter quarantines the instance and returns FAULT
//! (`BadRecords`, or `UnknownTag` for a tag outside the transport table). The adapter only decodes; the
//! per-call answer shapes (STREAM_FULL only from `emit`, E_CLOSE's WRITE*/SEND_TO* then CLOSE?) are the
//! connector session task's checks (§11.3), with one exception the IF gives the adapter: UPGRADE is taken only
//! as the whole answer to `emit(E_HEAD)` whose head is H_STATUS(101) (§8.7, §12.27 step 3).

use std::sync::atomic::AtomicBool;

use busbar_plugin_sdk::fail::fact::{FACT_BACKEND_STATUS, FACT_RETRY_AFTER_S};
use busbar_plugin_sdk::fail::failed::F_LIMIT;
use busbar_plugin_sdk::fail::{CallError, FaultReason};
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::out_bufs::{sync_out, HostOut};
use busbar_plugin_sdk::host_side::scrub::{fail_text, Scrub};
use busbar_plugin_sdk::records::{tag as generic, Rec, RecErr, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::transport::{
    self as t, tag, ConnInfo, CLOSE_ABORT, CLOSE_GRACEFUL, DG_SECURED, EV_KEYING, EV_PATH,
    EV_RENDEZVOUS, E_HEAD, FB_CLIENT, FB_SERVER, MSG_BINARY, MSG_FIN, MSG_TEXT, ROLE_CLIENT,
    ROLE_SERVER, SH_END_STREAM,
};
use busbar_plugin_sdk::types::{Bytes, Status, Str};
use busbar_plugin_sdk::wire::{Breach, Wire};

use crate::call::kinds::transport::{self as session_calls, Pieces, Proxy};
use crate::call::Mono;
use crate::instance::ErrorBook;
use busbar_ports::codec::transport::{decode_offer, encode_keying, encode_path, Offer};
use busbar_ports::transport::EmitParts;
use busbar_ports::transport::{
    ConnIn, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PluginCode;
use busbar_ports::PortError;

/// The clock reading of a session call. The transport port's session methods carry none today (only
/// `begin` does, in its connection record), so none is handed in; when the port gains the reading it
/// replaces this constant at each call below and nothing else changes.
const NOW: Mono = Mono::NONE;

/// The HTTP status of the one head an UPGRADE may answer (RFC 9110 §15.2.2).
const SWITCHING_PROTOCOLS: u32 = 101;

/// The port over one instance's proxy. `offer` ran once per declared side right after INSTANCE (`open`); its
/// answers are cached here for the instance's life (a different offer is a reconfigure, so a new instance).
pub struct TransportAdapter {
    proxy: Proxy,
    metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    /// The image's error book (§11.2), for the ERROR number of a REFUSED or FAILED answer.
    errors: &'static ErrorBook,
    /// The undeclared-number WARN latch `ErrorBook::resolve` takes.
    warned: AtomicBool,
    max_out: usize,
    facts: u64,
    /// The image's D_PROTOCOL names (the UPGRADE targets it serves), from describe.
    protocols: Box<[Box<str>]>,
    listener_slots: Box<[Box<str>]>,
    /// 1.6 growth: the image's declared schemes, upgrade words, message framing and owned head fields.
    declares: busbar_ports::transport::TransportDeclares,
    offers: Offers,
}

impl TransportAdapter {
    /// Builds the port right after INSTANCE: one `offer` call for each side the instance declares (FB_SERVER →
    /// ROLE_SERVER, FB_CLIENT → ROLE_CLIENT), before any `begin` (§8.7 `offer`). A refused, failed or malformed
    /// offer fails the open; a datagram-only instance makes no call.
    pub fn open(
        proxy: Proxy,
        errors: &'static ErrorBook,
        protocols: Box<[Box<str>]>,
        listener_slots: Box<[Box<str>]>,
    ) -> Result<Self, PortError> {
        Self::open_recording(proxy, errors, protocols, listener_slots, None)
    }

    pub(crate) fn open_recording(
        proxy: Proxy,
        errors: &'static ErrorBook,
        protocols: Box<[Box<str>]>,
        listener_slots: Box<[Box<str>]>,
        metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
    ) -> Result<Self, PortError> {
        let (facts, max_out) = {
            let inst = proxy.instance();
            (inst.facts, inst.max_out)
        };
        let mut adapter = TransportAdapter {
            proxy,
            metrics,
            errors,
            warned: AtomicBool::new(false),
            max_out,
            facts,
            protocols,
            listener_slots,
            declares: busbar_ports::transport::TransportDeclares::default(),
            offers: Offers::default(),
        };
        for role in declared_roles(facts) {
            let offer = adapter.offer(role)?;
            adapter.offers.set(role, offer);
        }
        Ok(adapter)
    }

    /// 1.6 growth: the declarations `codec::transport::decode_declares` judged at open.
    #[must_use]
    pub fn with_declares(mut self, declares: busbar_ports::transport::TransportDeclares) -> Self {
        self.declares = declares;
        self
    }

    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    /// One `offer(role)` call, decoded by A11's `decode_offer`.
    fn offer(&self, role: u32) -> Result<Offer, PortError> {
        sync_out(self.max_out, |out| {
            let a = self
                .proxy
                .offer(out, Mono::NONE, role)
                .map_err(PortError::Call)?;
            if !a.is_ok() {
                return Err(self.refusal(&a));
            }
            let offer = decode_offer(&a, role).map_err(|e| self.fault(Bad::Rec(e)))?;
            super::accepted(&a, self.metrics.as_deref(), offer)
        })
    }

    /// One session call: the proxy method `f` answers into the thread's `out`, then the answer is judged
    /// by the session's validator and decoded.
    fn call(
        &self,
        s: &mut TransportSession,
        call: Call<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
        f: impl for<'o> FnOnce(&mut TransportSession, &'o mut HostOut) -> Result<Answer<'o>, CallError>,
    ) -> Result<(), PortError> {
        sync_out(self.max_out, |out| {
            let a = f(s, out).map_err(PortError::Call)?;
            self.answer(&a, call, &mut s.wire, sink)
        })
    }

    fn answer(
        &self,
        a: &Answer<'_>,
        call: Call<'_>,
        wire: &mut Wire,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        if !a.is_ok() {
            return Err(self.refusal(a));
        }
        decode(a.records(), call, wire, sink).map_err(|bad| self.fault(bad))?;
        super::accepted(a, self.metrics.as_deref(), ())
    }

    /// A REFUSED or FAILED answer as the port's error. Until W1-L2 lands the one shared builder (§11.3, no
    /// frozen signature yet), this is the transport's copy of it, with the same inputs.
    fn refusal(&self, a: &Answer<'_>) -> PortError {
        let error = self.errors.resolve(a.fail_error(), &self.warned);
        shown(
            a.status,
            a.fail(),
            a.fail_fact(FACT_RETRY_AFTER_S),
            a.fail_fact(FACT_BACKEND_STATUS),
            error,
            &self.proxy.instance().scrub,
        )
    }

    /// The plugin broke the answer grammar: charge the instance on its one fault path (its breaker counts the
    /// fault and writes the health row of any transition) and answer FAULT.
    fn fault(&self, bad: Bad) -> PortError {
        if let Bad::Wire(breach) = bad {
            let inst = self.proxy.instance();
            tracing::error!(
                plugin = %inst.identity,
                instance = %inst.name,
                rule = ?breach.rule,
                stream = breach.stream,
                "transport_fault: the session broke a rule of the output rules; nothing of that answer is written"
            );
        }
        PortError::Call(self.proxy.instance().charge(bad.reason()))
    }
}

impl TransportPort for TransportAdapter {
    fn alpn(&self, role: u32) -> &[Box<str>] {
        self.offers.alpn(role)
    }

    fn defaults(&self, role: u32) -> &[(Box<str>, Box<str>)] {
        self.offers.defaults(role)
    }

    fn protocols(&self) -> &[Box<str>] {
        &self.protocols
    }

    fn listener_slots(&self) -> &[Box<str>] {
        &self.listener_slots
    }
    fn schemes(&self) -> &[busbar_ports::transport::DeclaredScheme] {
        &self.declares.schemes
    }
    fn upgrade_words(&self) -> &[Box<str>] {
        &self.declares.upgrade_words
    }
    fn messages(&self) -> bool {
        self.declares.messages
    }
    fn owned_head(&self) -> &[Box<str>] {
        &self.declares.owned_head
    }
    fn idle_notice(&self) -> bool {
        self.declares.idle
    }
    fn flush_notice(&self) -> bool {
        self.declares.flush
    }
    fn paced_notice(&self) -> bool {
        self.declares.paced
    }

    fn facts(&self) -> u64 {
        self.facts
    }

    fn begin(
        &self,
        c: &ConnIn<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        let info = conn_info(c);
        sync_out(self.max_out, |out| {
            let (handle, a) = self.proxy.begin(out, &info).map_err(PortError::Call)?;
            if !a.is_ok() {
                return Err(self.refusal(&a));
            }
            let Some(mut handle) = handle else {
                return Err(self.fault(Bad::Token));
            };
            // On a bad answer the handle drops here, which cancels the session (§10.4).
            // A session begun on an upgraded connection serves the upgraded exchange as stream 1: it
            // is open from `begin`, before any record (the adopting transport writes the 101 as a
            // part on it in this very answer).
            if info.flags & t::CONN_UPGRADED != 0 {
                handle.wire.adopt(1);
            }
            self.answer(&a, Call::Begin, &mut handle.wire, sink)?;
            Ok(handle)
        })
    }

    fn ingest(
        &self,
        s: &mut TransportSession,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        // The input's length is what the answer's one TAKEN is judged against (row 18).
        let input = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.call(s, Call::Ingest { input }, sink, |s, out| {
            session_calls::ingest(s, out, NOW, bytes)
        })
    }

    /// Every piece, E_REFUSE and E_CLOSE included, goes to the framer as handed (§8.7); the answer's shape for
    /// E_CLOSE and STREAM_FULL's stream are the connector's checks.
    fn emit(
        &self,
        s: &mut TransportSession,
        stream: u64,
        pieces: u32,
        arg: u32,
        credit: u64,
        parts: EmitParts<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        // The pieces and the parts must say the same thing: one entry per byte-carrying piece.
        let carried = |bit: u32, part: Option<&[u8]>| (pieces & bit != 0) == part.is_some();
        if !(carried(E_HEAD, parts.head)
            && carried(t::E_BODY, parts.body)
            && carried(t::E_TRAILERS, parts.trailers)
            && carried(t::E_END, parts.end)
            && carried(t::E_REFUSE, parts.refuse))
            || parts.end.is_some_and(|end| !end.is_empty())
            // E_REFUSE is sent alone (its one entry is the text), so a call never packs more
            // than four entries.
            || (parts.refuse.is_some() && pieces != t::E_REFUSE)
            || (credit != 0 && pieces & t::E_CONSUMED == 0)
        {
            return Err(emit_misuse());
        }
        let head = parts.head.unwrap_or(&[]);
        // What the engine asks of this stream, told to the session's validator before the call: the
        // pieces, the body bytes given, and the length of each sealed value the head declares (the
        // transport is told a sealed value's name and length, never the value).
        sealed_lengths(head, |lengths| {
            let body = parts.body.map_or(0, |body| body.len() as u64);
            s.wire.asked(stream, pieces, body, lengths);
        })
        .map_err(|_| emit_misuse())?;
        let call = Call::Emit {
            piece: pieces,
            stream,
            head,
        };
        self.call(s, call, sink, |s, out| {
            let parts = Pieces {
                head: parts.head,
                body: parts.body,
                trailers: parts.trailers,
                end: parts.end,
                refuse: parts.refuse,
            };
            session_calls::emit(s, out, NOW, stream, pieces, arg, credit, parts)
        })
    }

    fn timer(
        &self,
        s: &mut TransportSession,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.call(s, Call::Timer, sink, |s, out| {
            session_calls::timer(s, out, NOW)
        })
    }

    fn datagram(
        &self,
        s: &mut TransportSession,
        path: u32,
        secured: bool,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        let flags = if secured { DG_SECURED } else { 0 };
        self.call(s, Call::Other, sink, |s, out| {
            session_calls::datagram(s, out, NOW, path, flags, bytes)
        })
    }

    /// The argument is one record (R6b): EVENT_PATH and EVENT_KEYING through the §8.8 encoders, EV_RENDEZVOUS
    /// one generic TEXT. It is written into a `Reply`, which zeroes its bytes on growth and drop (I11: the
    /// keying material). `impl Writer for HostOut` is on dev; moving this onto the thread's `args` buffer is a later
    /// optimisation, not a correctness gap.
    fn event(
        &self,
        s: &mut TransportSession,
        ev: TransportEvent<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        let (code, arg) = event_arg(&ev).map_err(|_| too_big())?;
        self.call(s, Call::Other, sink, |s, out| {
            session_calls::event(s, out, NOW, code, arg.as_bytes())
        })
    }
}

/// The engine built an `emit` whose pieces and parts disagree, or a head it cannot read: the engine's
/// own fault, refused before any call (the plugin is not charged).
fn emit_misuse() -> PortError {
    PortError::Failed {
        code: busbar_plugin_sdk::fail::failed::F_LIMIT,
        text: Box::from("the engine built an emit whose pieces and parts disagree"),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

/// The length of each sealed value a head declares, in slot order (the position of each H_SEALED_PAIR
/// or H_SEALED_QUERY record among the head's sealed records). Handed to `f` from this stack: a head
/// with more sealed values than fit inline spills to the heap, once, for that call.
fn sealed_lengths(head: &[u8], f: impl FnOnce(&[u32])) -> Result<(), RecErr> {
    use busbar_plugin_sdk::vocab::head1::{tag as h, SealedPairRec};
    const INLINE: usize = 8;
    let mut inline = [0u32; INLINE];
    let mut spill: Vec<u32> = Vec::new();
    let mut n = 0usize;
    for rec in Records::new(head) {
        let rec = rec?;
        if !matches!(rec.tag, h::H_SEALED_PAIR | h::H_SEALED_QUERY) {
            continue;
        }
        let (sealed, _name) = rec.pod_tail::<SealedPairRec>()?;
        match inline.get_mut(n) {
            Some(slot) if spill.is_empty() => *slot = sealed.len,
            _ => {
                if spill.is_empty() {
                    spill.extend_from_slice(&inline);
                }
                spill.push(sealed.len);
            }
        }
        n += 1;
    }
    if spill.is_empty() {
        f(&inline[..n]);
    } else {
        f(&spill);
    }
    Ok(())
}

/// Core's own encode hit the record cap: a limit, not the plugin's fault.
fn too_big() -> PortError {
    PortError::Failed {
        code: F_LIMIT,
        text: Box::from("transport event argument over the record cap"),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

/// The EV_* code and its one-record argument.
fn event_arg(ev: &TransportEvent<'_>) -> Result<(u32, Reply), busbar_plugin_sdk::records::Full> {
    /// Record head, the 8-byte pod and the padding to the next multiple of 8.
    const ROOM: usize = 8 + 8 + 7;
    match *ev {
        TransportEvent::Path { path, flags, addr } => {
            let mut w = Reply::with_capacity(ROOM + addr.len());
            encode_path(&mut w, path, flags, addr)?;
            Ok((EV_PATH, w))
        }
        TransportEvent::Keying {
            path,
            profile,
            material,
        } => {
            let mut w = Reply::with_capacity(ROOM + material.len());
            encode_keying(&mut w, path, profile, material)?;
            Ok((EV_KEYING, w))
        }
        TransportEvent::Rendezvous(description) => {
            let mut w = Reply::with_capacity(ROOM + description.len());
            w.put_text(generic::TEXT, description)?;
            Ok((EV_RENDEZVOUS, w))
        }
    }
}

/// The roles `offer` is asked for, from the instance's FB_* facts, in that order.
fn declared_roles(facts: u64) -> impl Iterator<Item = u32> {
    [(FB_SERVER, ROLE_SERVER), (FB_CLIENT, ROLE_CLIENT)]
        .into_iter()
        .filter(move |(bit, _)| facts & bit != 0)
        .map(|(_, role)| role)
}

/// The cached `offer` answers. A side the instance does not declare stays empty.
struct Offers {
    server: Offer,
    client: Offer,
}

impl Default for Offers {
    fn default() -> Self {
        let none = || Offer {
            alpn: Box::default(),
            defaults: Box::default(),
        };
        Offers {
            server: none(),
            client: none(),
        }
    }
}

impl Offers {
    fn set(&mut self, role: u32, offer: Offer) {
        match role {
            ROLE_SERVER => self.server = offer,
            ROLE_CLIENT => self.client = offer,
            _ => {}
        }
    }

    /// ROLE_SERVER: what core's listener advertises; ROLE_CLIENT: what its TLS dial offers; any other role `&[]`.
    fn alpn(&self, role: u32) -> &[Box<str>] {
        match role {
            ROLE_SERVER => &self.server.alpn,
            ROLE_CLIENT => &self.client.alpn,
            _ => &[],
        }
    }

    /// ROLE_CLIENT only (`decode_offer` refuses PAIR on ROLE_SERVER).
    fn defaults(&self, role: u32) -> &[(Box<str>, Box<str>)] {
        match role {
            ROLE_CLIENT => &self.client.defaults,
            _ => &[],
        }
    }
}

/// The port's borrowed connection as the kind's view. `head` is carried as handed: CONN_UPGRADED's upgrade
/// request + H_STATUS(101) + the plane's PAIR*, and (round 27) CONN_DIAL's resolved opening (§8.7).
fn conn_info<'a>(c: &ConnIn<'a>) -> ConnInfo<'a> {
    ConnInfo {
        role: c.role,
        flags: c.flags,
        alpn: Str::new(c.alpn),
        sni: Str::new(c.sni),
        peer: Str::new(c.peer),
        local: Str::new(c.local),
        tls_peer_cert: Bytes::new(c.tls_peer_cert),
        leftover: Bytes::new(c.leftover),
        head: Bytes::new(c.head),
        local_fingerprint: Str::new(c.local_fingerprint),
        mono_ns: c.mono_ns,
    }
}

/// A REFUSED or FAILED answer's parts as the port's error: the plugin text scrubbed, then cut (§12.16
/// `fail_text`), the FAILED-only facts, and the resolved ERROR code.
pub fn shown(
    status: Status,
    fail: Option<(u32, &str)>,
    retry_after_s: Option<u64>,
    backend_status: Option<u64>,
    error: Option<PluginCode>,
    scrub: &Scrub,
) -> PortError {
    let Some((code, text)) = fail else {
        return PortError::Call(CallError::Fault(FaultReason::MissingFail));
    };
    let text: Box<str> = Box::from(&*fail_text(scrub, text));
    match status {
        Status::REFUSED => PortError::Refused { code, text, error },
        Status::FAILED => PortError::Failed {
            code,
            text,
            retry_after_s,
            backend_status,
            error,
        },
        other => PortError::Call(CallError::Fault(FaultReason::BadStatus(other.0))),
    }
}

/// What the adapter called, as far as the answer grammar depends on it.
#[derive(Clone, Copy)]
pub enum Call<'a> {
    Begin,
    /// `input` = the bytes handed in: the most the answer's TAKEN may state (row 18).
    Ingest {
        input: u32,
    },
    /// `piece` = the piece set; `head` = the E_HEAD entry's records (empty without one).
    Emit {
        piece: u32,
        stream: u64,
        head: &'a [u8],
    },
    /// `timer`: its answer states TAKEN 0 (it has no input).
    Timer,
    /// datagram, event.
    Other,
}

impl Call<'_> {
    /// The bytes the answer's one TAKEN may state at most: Some for `ingest` and `timer` (whose answers
    /// state exactly one), None for every other call (whose answers state none).
    fn input(self) -> Option<u32> {
        match self {
            Call::Ingest { input } => Some(input),
            Call::Timer => Some(0),
            Call::Begin | Call::Emit { .. } | Call::Other => None,
        }
    }

    /// An `emit` whose pieces include E_HEAD on stream 0: the engine asks a dialled session to open a
    /// stream. Only that call may be answered STREAM_BUSY.
    fn opens_a_stream(self) -> bool {
        matches!(self, Call::Emit { piece, stream: 0, .. } if piece & E_HEAD != 0)
    }

    /// UPGRADE answers only `emit(E_HEAD)` whose head is H_STATUS(101) (§8.7 UPGRADE, round 13); whether the
    /// stream is a ROUTE_UPGRADE stream is core's to know (§12.27).
    fn upgrades(self) -> bool {
        match self {
            Call::Emit { piece, head, .. } => {
                piece & E_HEAD != 0 && head_status(head) == Some(SWITCHING_PROTOCOLS)
            }
            Call::Begin | Call::Ingest { .. } | Call::Timer | Call::Other => false,
        }
    }
}

/// The H_STATUS of core-written head records, if any.
fn head_status(head: &[u8]) -> Option<u32> {
    Records::new(head)
        .map_while(Result::ok)
        .find(|rec| rec.tag == generic::H_STATUS)
        .and_then(|rec| rec.pod::<U32Rec>().ok())
        .map(|status| status.value)
}

/// Why an answer is not one: FAULT BadRecords, UnknownTag, or MissingToken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    Rec(RecErr),
    Tag(u16),
    Token,
    /// A breach of the output rules, with the rule and the stream the record named.
    Wire(Breach),
}

impl From<RecErr> for Bad {
    fn from(e: RecErr) -> Self {
        Bad::Rec(e)
    }
}

impl Bad {
    pub fn reason(self) -> FaultReason {
        match self {
            Bad::Rec(e) => FaultReason::BadRecords(e),
            Bad::Tag(t) => FaultReason::UnknownTag(t),
            Bad::Token => FaultReason::MissingToken,
            // Every breach of the output rules is FAULT BadRecords for the whole answer; the rule and
            // the stream go to the audit line (`TransportAdapter::fault`).
            Bad::Wire(_) => FaultReason::BadRecords(RecErr::Size),
        }
    }
}

/// A grammar breach (count, order, length, flag bit): `RecErr::Size`, as A11's `decode_offer`.
const GRAMMAR: Bad = Bad::Rec(RecErr::Size);

/// The whole answer is checked first, then handed to `sink`; a bad answer gives the sink nothing.
/// `wire` is the session's one validator of the output rules (rules L1 to L7 and L9): every record of
/// the answer passes through it, in order, in the checking pass. A breach leaves `wire` mid-answer,
/// which is right: a breach ends the session.
pub fn decode(
    recs: Records<'_>,
    call: Call<'_>,
    wire: &mut Wire,
    sink: &mut dyn FnMut(TransportOut<'_>),
) -> Result<(), Bad> {
    // An answer with no records has nothing to check and nothing to deliver; only `begin` (its
    // SESSION statement), `ingest` and `timer` (their TAKEN) must speak.
    if recs.rest().is_empty() && !matches!(call, Call::Begin) && call.input().is_none() {
        return Ok(());
    }
    walk(recs, call, Some(wire), &mut |_: TransportOut<'_>| {})?;
    walk(recs, call, None, sink)
}

/// One pass over an OK answer's records (the leading TOKEN of `begin` is already gone, §10.2). A METRIC
/// record is passed over: `decode_metrics` reads it (§12.17). `wire` is Some in the checking pass.
fn walk(
    recs: Records<'_>,
    call: Call<'_>,
    mut wire: Option<&mut Wire>,
    sink: &mut dyn FnMut(TransportOut<'_>),
) -> Result<(), Bad> {
    let mut seen = false;
    let mut upgraded = false;
    let mut after_upgrade = false;
    // `begin` stated its SESSION; a STREAM_BUSY must be the answer's only record.
    let mut stated = false;
    let mut alone = false;
    // Row 18: the one TAKEN of an `ingest` or `timer` answer, read in this same walk (no other pass).
    let mut taken = false;
    for rec in recs {
        let rec = rec?;
        if rec.tag == generic::METRIC {
            if wire.is_some() {
                busbar_plugin_sdk::host_side::answer::decode_metric(rec.body)?;
            }
            continue;
        }
        if alone || (matches!(call, Call::Begin) && !stated && rec.tag != tag::SESSION) {
            return Err(GRAMMAR);
        }
        if let Some(wire) = wire.as_deref_mut() {
            wire.record(rec.tag, rec.body).map_err(Bad::Wire)?;
        }
        let leftover_ok = core::mem::replace(&mut after_upgrade, false);
        // After UPGRADE the answer holds at most its one LEFTOVER (§12.27 step 3: the framer writes nothing).
        if upgraded && !(leftover_ok && rec.tag == tag::LEFTOVER) {
            return Err(GRAMMAR);
        }
        let out = match rec.tag {
            // The one set of output rules. The record was judged by the session's validator in the checking
            // pass (rules L1 to L7 and L9); here it is only read for the engine's writer.
            tag::WIRE_PART => {
                let (part, bytes) = rec.pod_tail::<t::WirePart>()?;
                TransportOut::WirePart {
                    stream: part.stream,
                    payload: part.class == t::WIRE_PAYLOAD,
                    bytes,
                }
            }
            tag::WIRE_SEALED => {
                let sealed = rec.pod::<t::WireSealed>()?;
                TransportOut::WireSealed {
                    stream: sealed.stream,
                    slot: sealed.slot,
                    offset: sealed.offset,
                    len: sealed.len,
                }
            }
            tag::WIRE_END => {
                let end = rec.pod::<t::WireEnd>()?;
                TransportOut::WireEnd {
                    stream: end.stream,
                    how: end.how,
                    arg: end.arg,
                }
            }
            // `begin`'s statement of what the session is: exactly one, first in the answer.
            tag::SESSION => {
                if !matches!(call, Call::Begin) || seen {
                    return Err(GRAMMAR);
                }
                let s = rec.pod::<t::SessionRec>()?;
                reserved(s._r)?;
                bits(s.flags, t::S_MULTIPLEX)?;
                let multiplex = s.flags & t::S_MULTIPLEX != 0;
                // The two windows are stated exactly when the session carries several lanes.
                let windows = (s.stream_window != 0, s.conn_window != 0);
                if windows != (multiplex, multiplex) {
                    return Err(GRAMMAR);
                }
                stated = true;
                TransportOut::Session {
                    multiplex,
                    stream_window: s.stream_window,
                    conn_window: s.conn_window,
                }
            }
            // The answer of an `emit` whose pieces include E_HEAD on stream 0 when the session can
            // carry no more lanes now: alone in its answer, nothing was taken.
            tag::STREAM_BUSY => {
                empty(&rec)?;
                if seen || !call.opens_a_stream() {
                    return Err(GRAMMAR);
                }
                alone = true;
                // Nothing was opened: what the dial's set said is no longer pending.
                if let Some(wire) = wire.as_deref_mut() {
                    wire.busy();
                }
                TransportOut::StreamBusy
            }
            // The session will open no further stream; the lanes it carries go on.
            tag::NO_NEW_STREAMS => {
                empty(&rec)?;
                TransportOut::NoNewStreams
            }
            tag::CLOSE => {
                let c = rec.pod::<t::CloseRec>()?;
                reserved(c._r)?;
                match c.how {
                    CLOSE_GRACEFUL => TransportOut::Close { abort: false },
                    CLOSE_ABORT => TransportOut::Close { abort: true },
                    _ => return Err(GRAMMAR),
                }
            }
            tag::WAKE_AT => TransportOut::WakeAt(rec.pod::<t::WakeAt>()?.mono_ns),
            tag::UPGRADE => {
                if seen || !call.upgrades() {
                    return Err(GRAMMAR);
                }
                upgraded = true;
                after_upgrade = true;
                TransportOut::Upgrade {
                    protocol: rec.text()?,
                }
            }
            tag::LEFTOVER => {
                if !leftover_ok {
                    return Err(GRAMMAR);
                }
                TransportOut::Leftover(rec.body)
            }
            tag::STREAM_HEAD => {
                let (h, tail) = rec.pod_tail::<t::StreamHead>()?;
                reserved(h._r)?;
                bits(h.flags, SH_END_STREAM)?;
                TransportOut::StreamHead {
                    stream: h.stream,
                    end_stream: h.flags & SH_END_STREAM != 0,
                    head: framed(tail)?,
                }
            }
            tag::STREAM_BODY => {
                let (b, tail) = rec.pod_tail::<t::StreamBody>()?;
                reserved(b._r)?;
                msg_flags(b.flags)?;
                TransportOut::StreamBody {
                    stream: b.stream,
                    flags: b.flags,
                    bytes: tail,
                }
            }
            tag::STREAM_END => TransportOut::StreamEnd(stream(&rec)?),
            tag::STREAM_RESET => {
                let r = rec.pod::<t::StreamReset>()?;
                // The far end guarantees it did not act on the stream: the engine may send the
                // request once more on another connection, recorded, never silently.
                bits(r.flags, t::RESET_NOT_PROCESSED)?;
                TransportOut::StreamReset {
                    stream: r.stream,
                    code: r.code,
                    not_processed: r.flags & t::RESET_NOT_PROCESSED != 0,
                }
            }
            tag::STREAM_TRAILERS => {
                let (f, tail) = rec.pod_tail::<t::StreamFlow>()?;
                TransportOut::StreamTrailers {
                    stream: f.stream,
                    pairs: pairs(tail)?,
                }
            }
            tag::STREAM_OPENED => TransportOut::StreamOpened(stream(&rec)?),
            tag::STREAM_FULL => TransportOut::StreamFull(stream(&rec)?),
            tag::STREAM_WRITABLE => TransportOut::StreamWritable(stream(&rec)?),
            tag::SEND_TO => {
                let (d, tail) = rec.pod_tail::<t::SendTo>()?;
                bits(d.flags, DG_SECURED)?;
                TransportOut::SendTo {
                    path: d.path,
                    secured: d.flags & DG_SECURED != 0,
                    bytes: tail,
                }
            }
            tag::SECURE => {
                let (sec, tail) = rec.pod_tail::<t::SecureRec>()?;
                // digest_len 0 is FAULT (§8.7 SecureRec); the tail is exactly the digest.
                if sec.digest_len == 0 || usize::try_from(sec.digest_len).ok() != Some(tail.len()) {
                    return Err(GRAMMAR);
                }
                TransportOut::Secure {
                    path: sec.path,
                    role: sec.role,
                    alg: sec.alg,
                    peer_fingerprint: tail,
                }
            }
            tag::RENDEZVOUS => TransportOut::Rendezvous(rec.text()?),
            tag::PATH_TARGET => TransportOut::PathTarget(rec.text()?),
            tag::PATH_PROVEN => {
                let p = rec.pod::<t::PathReqRec>()?;
                if p.from != 0 {
                    return Err(GRAMMAR);
                }
                TransportOut::PathProven { path: p.path }
            }
            tag::PATH_BIND => {
                let p = rec.pod::<t::PathReqRec>()?;
                if p.from != 0 {
                    return Err(GRAMMAR);
                }
                TransportOut::PathBind {
                    path: p.path,
                    from: None,
                }
            }
            tag::PATH_REBIND => {
                let p = rec.pod::<t::PathReqRec>()?;
                TransportOut::PathBind {
                    path: p.path,
                    from: Some(p.from),
                }
            }
            // Row 18: the bytes of the input the session consumed; exactly one, in an `ingest` or
            // `timer` answer only, never more than the input.
            tag::TAKEN => {
                let n = rec.pod::<U32Rec>()?;
                reserved(n._r)?;
                match call.input() {
                    Some(input) if !taken && n.value <= input => {}
                    _ => return Err(GRAMMAR),
                }
                taken = true;
                TransportOut::Taken(n.value)
            }
            other => return Err(Bad::Tag(other)),
        };
        seen = true;
        sink(out);
    }
    // `begin` answers with exactly one SESSION, first.
    if matches!(call, Call::Begin) && !stated {
        return Err(GRAMMAR);
    }
    // `ingest` and `timer` answer with exactly one TAKEN.
    if call.input().is_some() && !taken {
        return Err(GRAMMAR);
    }
    Ok(())
}

/// A reserved pod field must be 0.
fn reserved(r: u32) -> Result<(), Bad> {
    if r == 0 {
        Ok(())
    } else {
        Err(Bad::Rec(RecErr::Reserved))
    }
}

/// `flags` sets no bit outside `allowed`.
fn bits(flags: u32, allowed: u32) -> Result<(), Bad> {
    if flags & !allowed == 0 {
        Ok(())
    } else {
        Err(GRAMMAR)
    }
}

/// STREAM_BODY flags (§8.7, C-MSG-FLAGS): 0 for a byte stream; else MSG_TEXT or MSG_BINARY (exactly one) on
/// every fragment of a message, plus MSG_FIN on its last.
fn msg_flags(flags: u32) -> Result<(), Bad> {
    bits(flags, MSG_TEXT | MSG_BINARY | MSG_FIN)?;
    match flags & (MSG_TEXT | MSG_BINARY) {
        0 if flags == 0 => Ok(()),
        MSG_TEXT | MSG_BINARY => Ok(()),
        _ => Err(GRAMMAR),
    }
}

/// A body that is exactly one stream id (StreamFlow).
fn stream(rec: &Rec<'_>) -> Result<u64, Bad> {
    Ok(rec.pod::<t::StreamFlow>()?.stream)
}

fn empty(rec: &Rec<'_>) -> Result<(), Bad> {
    if rec.body.is_empty() {
        Ok(())
    } else {
        Err(GRAMMAR)
    }
}

/// Nested records that frame (the head's tags are the kernel's to read).
fn framed(tail: &[u8]) -> Result<Records<'_>, Bad> {
    for rec in Records::new(tail) {
        rec?;
    }
    Ok(Records::new(tail))
}

/// Nested records that are all well-formed PAIRs (STREAM_TRAILERS).
fn pairs(tail: &[u8]) -> Result<Records<'_>, Bad> {
    for rec in Records::new(tail) {
        let rec = rec?;
        if rec.tag != generic::PAIR {
            return Err(GRAMMAR);
        }
        rec.pair()?;
    }
    Ok(Records::new(tail))
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::fail::refused::R_DENIED;
    use busbar_plugin_sdk::host_side::scrub::FAIL_TEXT_SHOWN;
    use busbar_plugin_sdk::records::Full;
    use busbar_plugin_sdk::transport::{
        CloseRec, PathReqRec, SecureRec, SendTo, StreamBody, StreamFlow, StreamHead, StreamReset,
        WakeAt, E_BODY, FB_DATAGRAM, ROLE_DATAGRAM,
    };

    fn answer(f: impl FnOnce(&mut Reply) -> Result<(), Full>) -> Reply {
        let mut out = Reply::new();
        f(&mut out).expect("the test answer fits");
        out
    }

    /// One line per sink item, so a whole answer compares as one list.
    fn label(o: &TransportOut<'_>) -> String {
        match o {
            TransportOut::WirePart {
                stream,
                payload,
                bytes,
            } => format!(
                "wire {stream} {} {}",
                if *payload { "payload" } else { "control" },
                String::from_utf8_lossy(bytes)
            ),
            TransportOut::WireSealed {
                stream,
                slot,
                offset,
                len,
            } => format!("sealed {stream} slot={slot} {offset}+{len}"),
            TransportOut::WireEnd { stream, how, arg } => format!("wire-end {stream} {how} {arg}"),
            TransportOut::Session {
                multiplex,
                stream_window,
                conn_window,
            } => format!("session multiplex={multiplex} {stream_window} {conn_window}"),
            TransportOut::StreamBusy => "busy".into(),
            TransportOut::NoNewStreams => "no-new-streams".into(),
            TransportOut::Close { abort } => format!("close abort={abort}"),
            TransportOut::WakeAt(ns) => format!("wake {ns}"),
            TransportOut::Upgrade { protocol } => format!("upgrade {protocol}"),
            TransportOut::Leftover(b) => format!("leftover {}", String::from_utf8_lossy(b)),
            TransportOut::StreamHead {
                stream,
                end_stream,
                head,
            } => format!("head {stream} end={end_stream} recs={}", head.count()),
            TransportOut::StreamBody {
                stream,
                flags,
                bytes,
            } => format!(
                "body {stream} flags={flags} {}",
                String::from_utf8_lossy(bytes)
            ),
            TransportOut::StreamEnd(s) => format!("end {s}"),
            TransportOut::StreamReset {
                stream,
                code,
                not_processed,
            } => format!("reset {stream} {code} not_processed={not_processed}"),
            TransportOut::StreamTrailers { stream, pairs } => {
                format!("trailers {stream} pairs={}", pairs.count())
            }
            TransportOut::StreamOpened(s) => format!("opened {s}"),
            TransportOut::StreamFull(s) => format!("full {s}"),
            TransportOut::StreamWritable(s) => format!("writable {s}"),
            TransportOut::SendTo {
                path,
                secured,
                bytes,
            } => format!(
                "send {path} secured={secured} {}",
                String::from_utf8_lossy(bytes)
            ),
            TransportOut::Secure {
                path,
                role,
                alg,
                peer_fingerprint,
            } => format!("secure {path} {role} {alg} len={}", peer_fingerprint.len()),
            TransportOut::Rendezvous(d) => format!("rendezvous {d}"),
            TransportOut::PathTarget(a) => format!("target {a}"),
            TransportOut::PathProven { path } => format!("proven {path}"),
            TransportOut::PathBind { path, from } => format!("bind {path} from={from:?}"),
            TransportOut::Taken(n) => format!("taken {n}"),
        }
    }

    /// An `ingest` of an input longer than any answer here names: the tests of the other records.
    const INGEST: Call<'static> = Call::Ingest { input: u32::MAX };

    fn taken(w: &mut Reply, n: u32) -> Result<(), Full> {
        w.put_pod(tag::TAKEN, &U32Rec { value: n, _r: 0 })
    }

    /// One answer of a fresh session.
    fn run(out: &Reply, call: Call<'_>) -> Result<Vec<String>, Bad> {
        run_on(&mut Wire::new(), out, call)
    }

    /// One answer of the session whose output state is `wire`. These tests are about the other
    /// records: an `ingest` or `timer` answer that states no TAKEN is given its one (TAKEN 0, at the
    /// end) and the TAKEN item is left out of the list. The TAKEN rules are [`exact`]'s.
    fn run_on(wire: &mut Wire, out: &Reply, call: Call<'_>) -> Result<Vec<String>, Bad> {
        let stated;
        let out = if matches!(call, Call::Ingest { .. } | Call::Timer)
            && !Records::new(out.as_bytes()).any(|rec| rec.is_ok_and(|rec| rec.tag == tag::TAKEN))
        {
            stated = answer(|w| {
                for rec in Records::new(out.as_bytes()).flatten() {
                    w.put(rec.tag, rec.body)?;
                }
                taken(w, 0)
            });
            &stated
        } else {
            out
        };
        let mut seen = exact_on(wire, out, call)?;
        seen.retain(|item| !item.starts_with("taken "));
        Ok(seen)
    }

    /// One answer of a fresh session, as written: nothing added, nothing left out.
    fn exact(out: &Reply, call: Call<'_>) -> Result<Vec<String>, Bad> {
        exact_on(&mut Wire::new(), out, call)
    }

    fn exact_on(wire: &mut Wire, out: &Reply, call: Call<'_>) -> Result<Vec<String>, Bad> {
        let mut seen = Vec::new();
        decode(
            Records::new(out.as_bytes()),
            call,
            wire,
            &mut |o: TransportOut<'_>| seen.push(label(&o)),
        )?;
        Ok(seen)
    }

    /// Row 18 (interface move): every `ingest` and `timer` answer states TAKEN exactly once, at most
    /// the input's length (a timer has none: 0); a missing, a second or a larger TAKEN is FAULT
    /// BadRecords, and so is TAKEN in any other answer. It rides the answer: no other call is made.
    #[test]
    fn an_ingest_or_timer_answer_states_taken_once_within_its_input() {
        let five = answer(|w| taken(w, 5));
        for input in [5, 9] {
            assert_eq!(
                exact(&five, Call::Ingest { input }),
                Ok(vec!["taken 5".to_owned()])
            );
        }
        assert_eq!(exact(&five, Call::Ingest { input: 4 }), Err(GRAMMAR));
        // Missing: an empty answer, and one that says something else.
        assert_eq!(
            exact(&Reply::new(), Call::Ingest { input: 4 }),
            Err(GRAMMAR)
        );
        assert_eq!(exact(&Reply::new(), Call::Timer), Err(GRAMMAR));
        let wake = answer(|w| w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 1 }));
        assert_eq!(exact(&wake, Call::Ingest { input: 4 }), Err(GRAMMAR));
        assert_eq!(exact(&wake, Call::Timer), Err(GRAMMAR));
        let twice = answer(|w| {
            taken(w, 1)?;
            taken(w, 1)
        });
        assert_eq!(exact(&twice, Call::Ingest { input: 4 }), Err(GRAMMAR));
        // It rides the answer wherever the session writes it.
        let ridden = answer(|w| {
            taken(w, 2)?;
            w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 3 })
        });
        assert_eq!(
            exact(&ridden, Call::Ingest { input: 2 }),
            Ok(vec!["taken 2".to_owned(), "wake 3".to_owned()])
        );
        // A timer has no input.
        let none = answer(|w| taken(w, 0));
        assert_eq!(exact(&none, Call::Timer), Ok(vec!["taken 0".to_owned()]));
        assert_eq!(exact(&five, Call::Timer), Err(GRAMMAR));
        // Nowhere else.
        let emit = Call::Emit {
            piece: E_BODY,
            stream: 1,
            head: &[],
        };
        for call in [Call::Other, emit] {
            assert_eq!(exact(&none, call), Err(GRAMMAR));
        }
        let mut wire = Wire::new();
        assert_eq!(exact_on(&mut wire, &none, Call::Begin), Err(GRAMMAR));
    }

    fn part(w: &mut Reply, stream: u64, class: u32, bytes: &[u8]) -> Result<(), Full> {
        let rec = t::WirePart {
            stream,
            class,
            _r: 0,
        };
        w.put_pod_tail(tag::WIRE_PART, &rec, bytes)
    }

    fn sealed(w: &mut Reply, stream: u64, slot: u32, offset: u32, len: u32) -> Result<(), Full> {
        let rec = t::WireSealed {
            stream,
            slot,
            offset,
            len,
            _r: 0,
        };
        w.put_pod(tag::WIRE_SEALED, &rec)
    }

    fn end(w: &mut Reply, stream: u64, how: u32, arg: u32) -> Result<(), Full> {
        w.put_pod(tag::WIRE_END, &t::WireEnd { stream, how, arg })
    }

    /// An accepted connection's request on `stream`: the STREAM_HEAD that opens it.
    fn opened_by_head(wire: &mut Wire, stream: u64) {
        let head = head_with_status(200);
        let out = answer(|w| {
            let sh = StreamHead {
                stream,
                flags: SH_END_STREAM,
                _r: 0,
            };
            w.put_pod_tail(tag::STREAM_HEAD, &sh, head.as_bytes())
        });
        run_on(wire, &out, INGEST).expect("the request head");
    }

    /// One whole answer on an accepted connection: the engine gives a head, seven body bytes and the
    /// end; the session writes control, payload and one flushed end.
    #[test]
    fn a_whole_answer_reaches_the_sink_in_wire_order() {
        let mut wire = Wire::new();
        opened_by_head(&mut wire, 7);
        wire.asked(7, E_HEAD | E_BODY | t::E_END, 7, &[]);
        let out = answer(|w| {
            part(w, 0, t::WIRE_CONTROL, b"settings")?;
            part(w, 7, t::WIRE_CONTROL, b"head")?;
            part(w, 7, t::WIRE_PAYLOAD, b"payload")?;
            end(w, 7, t::END_FLUSH, 0)
        });
        let emit = Call::Emit {
            piece: E_HEAD | E_BODY | t::E_END,
            stream: 7,
            head: &[],
        };
        assert_eq!(
            run_on(&mut wire, &out, emit).expect("a whole answer"),
            [
                "wire 0 control settings",
                "wire 7 control head",
                "wire 7 payload payload",
                "wire-end 7 1 0"
            ]
        );
        assert_eq!(wire.open_streams(), 0);
    }

    /// A dialled request with one sealed header: the head spills its sealed mark between two control
    /// parts, and the engine is told where slot 0's bytes go. The transport never held the value.
    #[test]
    fn a_sealed_value_is_marked_in_order_with_the_parts_around_it() {
        let mut wire = Wire::new();
        // E_HEAD on stream 0 asks the session to open a stream; the head declared one 40-byte value.
        wire.asked(0, E_HEAD, 0, &[40]);
        let out = answer(|w| {
            w.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: 3 })?;
            part(w, 3, t::WIRE_CONTROL, b"POST / HTTP/1.1\r\nx-api-key: ")?;
            sealed(w, 3, 0, 0, 40)?;
            part(w, 3, t::WIRE_CONTROL, b"\r\n\r\n")
        });
        let dial = Call::Emit {
            piece: E_HEAD,
            stream: 0,
            head: &[],
        };
        assert_eq!(
            run_on(&mut wire, &out, dial).expect("a sealed head"),
            [
                "opened 3",
                "wire 3 control POST / HTTP/1.1\r\nx-api-key: ",
                "sealed 3 slot=0 0+40",
                "wire 3 control \r\n\r\n"
            ]
        );
    }

    /// Each rule of the output rules the engine checks: the whole answer is refused, a valid prefix
    /// never reaches the sink, and the breach names its rule.
    #[test]
    fn a_breach_of_the_output_model_gives_the_sink_nothing_and_names_its_rule() {
        use busbar_plugin_sdk::wire::Rule;
        type Build = fn(&mut Reply) -> Result<(), Full>;
        let cases: [(Rule, Build); 7] = [
            // L2: a part on a stream that is not open.
            (Rule::L2, |w| part(w, 9, t::WIRE_CONTROL, b"x")),
            // L3: payload on the connection's own stream.
            (Rule::L3, |w| part(w, 0, t::WIRE_PAYLOAD, b"x")),
            // L4: a second end for the stream.
            (Rule::L4, |w| {
                part(w, 7, t::WIRE_PAYLOAD, b"payload")?;
                end(w, 7, t::END_FLUSH, 0)?;
                end(w, 7, t::END_FLUSH, 0)
            }),
            // L6: fewer payload bytes than the body the engine gave.
            (Rule::L6, |w| {
                part(w, 7, t::WIRE_PAYLOAD, b"pay")?;
                end(w, 7, t::END_FLUSH, 0)
            }),
            // L7: a part after the connection's shutdown end.
            (Rule::L7, |w| {
                part(w, 7, t::WIRE_PAYLOAD, b"payload")?;
                end(w, 7, t::END_SHUTDOWN, 0)?;
                part(w, 0, t::WIRE_CONTROL, b"late")
            }),
            // L9: a sealed mark for a slot the engine never declared.
            (Rule::L9, |w| sealed(w, 7, 0, 0, 4)),
            // A malformed record: an empty part.
            (Rule::Record, |w| part(w, 7, t::WIRE_CONTROL, b"")),
        ];
        for (rule, build) in cases {
            let mut wire = Wire::new();
            opened_by_head(&mut wire, 7);
            wire.asked(7, E_HEAD | E_BODY | t::E_END, 7, &[]);
            let out = answer(|w| {
                part(w, 0, t::WIRE_CONTROL, b"must not escape")?;
                build(w)
            });
            let mut calls = 0;
            let error = decode(
                Records::new(out.as_bytes()),
                Call::Other,
                &mut wire,
                &mut |_| calls += 1,
            )
            .expect_err("a breach");
            assert!(
                matches!(error, Bad::Wire(breach) if breach.rule == rule),
                "{rule:?}: {error:?}"
            );
            assert_eq!(error.reason(), FaultReason::BadRecords(RecErr::Size));
            assert_eq!(calls, 0, "{rule:?}: no valid prefix may escape");
        }
    }

    /// L5: a transport cannot declare an end the engine did not ask for.
    #[test]
    fn an_end_the_engine_did_not_ask_for_is_a_breach() {
        use busbar_plugin_sdk::wire::Rule;
        let mut wire = Wire::new();
        opened_by_head(&mut wire, 7);
        wire.asked(7, E_HEAD | E_BODY, 7, &[]);
        let out = answer(|w| {
            part(w, 7, t::WIRE_PAYLOAD, b"payload")?;
            end(w, 7, t::END_FLUSH, 0)
        });
        let error = run_on(&mut wire, &out, Call::Other).expect_err("an early end");
        assert!(
            matches!(error, Bad::Wire(breach) if breach.rule == Rule::L5 && breach.stream == 7)
        );
        // END_FAILED is the transport's to state at any time.
        let mut wire = Wire::new();
        opened_by_head(&mut wire, 7);
        let failed = answer(|w| end(w, 7, t::END_FAILED, 11));
        assert_eq!(
            run_on(&mut wire, &failed, Call::Other).expect("a failed end"),
            ["wire-end 7 3 11"]
        );
    }

    /// `begin` states what the session is, exactly once and first; the windows are stated exactly when
    /// the session carries several lanes.
    #[test]
    fn begin_states_the_session_once_and_first() {
        let session = |flags: u32, stream_window: u32, conn_window: u32| {
            answer(|w| {
                w.put_pod(
                    tag::SESSION,
                    &t::SessionRec {
                        flags,
                        stream_window,
                        conn_window,
                        _r: 0,
                    },
                )
            })
        };
        assert_eq!(
            run(&session(0, 0, 0), Call::Begin).expect("one stream at a time"),
            ["session multiplex=false 0 0"]
        );
        assert_eq!(
            run(&session(t::S_MULTIPLEX, 65_535, 1 << 20), Call::Begin).expect("multiplexing"),
            ["session multiplex=true 65535 1048576"]
        );
        // No statement, a window without S_MULTIPLEX, S_MULTIPLEX without its windows, an unknown flag.
        assert_eq!(run(&answer(|_| Ok(())), Call::Begin), Err(GRAMMAR));
        assert_eq!(run(&session(0, 1, 0), Call::Begin), Err(GRAMMAR));
        assert_eq!(
            run(&session(t::S_MULTIPLEX, 0, 1), Call::Begin),
            Err(GRAMMAR)
        );
        assert_eq!(run(&session(2, 0, 0), Call::Begin), Err(GRAMMAR));
        // Not first, twice, or outside `begin`.
        let late = answer(|w| {
            w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 1 })?;
            w.put_pod(
                tag::SESSION,
                &t::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )
        });
        assert_eq!(run(&late, Call::Begin), Err(GRAMMAR));
        let twice = answer(|w| {
            let rec = t::SessionRec {
                flags: 0,
                stream_window: 0,
                conn_window: 0,
                _r: 0,
            };
            w.put_pod(tag::SESSION, &rec)?;
            w.put_pod(tag::SESSION, &rec)
        });
        assert_eq!(run(&twice, Call::Begin), Err(GRAMMAR));
        assert_eq!(run(&session(0, 0, 0), INGEST), Err(GRAMMAR));
    }

    /// A dialled request sent as one set (head, body and end on stream 0) is answered whole in the
    /// answer that opens its stream: what the set said waits for STREAM_OPENED (fit 1, from `wire`).
    #[test]
    fn a_dialled_request_sent_as_one_set_ends_whole_in_the_answer_that_opened_it() {
        let mut wire = Wire::new();
        let pieces = E_HEAD | E_BODY | t::E_END;
        wire.asked(0, pieces, 2, &[]);
        let out = answer(|w| {
            w.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: 7 })?;
            part(w, 7, t::WIRE_CONTROL, b"POST / HTTP/1.1\r\n\r\n")?;
            part(w, 7, t::WIRE_PAYLOAD, b"{}")?;
            end(w, 7, t::END_FLUSH, 0)
        });
        let dial = Call::Emit {
            piece: pieces,
            stream: 0,
            head: &[],
        };
        assert_eq!(
            run_on(&mut wire, &out, dial).expect("one set, one answer"),
            [
                "opened 7",
                "wire 7 control POST / HTTP/1.1\r\n\r\n",
                "wire 7 payload {}",
                "wire-end 7 1 0"
            ]
        );
        assert_eq!(wire.open_streams(), 0);
    }

    /// An upgraded connection's stream 1 is open from `begin`: the adopting transport writes its 101
    /// on it in the `begin` answer, after stating the session (fit 2, from `wire`).
    #[test]
    fn an_upgraded_sessions_stream_is_open_from_begin() {
        let out = answer(|w| {
            w.put_pod(
                tag::SESSION,
                &t::SessionRec {
                    flags: 0,
                    stream_window: 0,
                    conn_window: 0,
                    _r: 0,
                },
            )?;
            part(
                w,
                1,
                t::WIRE_CONTROL,
                b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            )
        });
        let mut adopted = Wire::new();
        adopted.adopt(1);
        assert_eq!(
            run_on(&mut adopted, &out, Call::Begin).expect("the adopted stream"),
            [
                "session multiplex=false 0 0",
                "wire 1 control HTTP/1.1 101 Switching Protocols\r\n\r\n"
            ]
        );
        // Without the adoption the same answer names a stream that is not open.
        let error = run(&out, Call::Begin).expect_err("not adopted");
        assert!(matches!(error, Bad::Wire(breach) if breach.stream == 1));
    }

    /// STREAM_BUSY answers only an `emit` that asks a dialled session to open a stream, alone;
    /// NO_NEW_STREAMS may come with anything.
    #[test]
    fn busy_answers_alone_and_only_a_stream_opening_emit() {
        let busy = answer(|w| w.put(tag::STREAM_BUSY, b""));
        let dial = Call::Emit {
            piece: E_HEAD,
            stream: 0,
            head: &[],
        };
        assert_eq!(run(&busy, dial).expect("busy"), ["busy"]);
        let on_a_stream = Call::Emit {
            piece: E_HEAD,
            stream: 5,
            head: &[],
        };
        for call in [INGEST, Call::Other, on_a_stream] {
            assert_eq!(run(&busy, call), Err(GRAMMAR));
        }
        let not_alone = answer(|w| {
            w.put(tag::STREAM_BUSY, b"")?;
            w.put(tag::NO_NEW_STREAMS, b"")
        });
        assert_eq!(run(&not_alone, dial), Err(GRAMMAR));
        let draining = answer(|w| {
            w.put(tag::NO_NEW_STREAMS, b"")?;
            w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 5 })
        });
        assert_eq!(
            run(&draining, INGEST).expect("draining"),
            ["no-new-streams", "wake 5"]
        );
    }

    fn head_with_status(status: u32) -> Reply {
        answer(|w| {
            w.put_pod(
                generic::H_STATUS,
                &U32Rec {
                    value: status,
                    _r: 0,
                },
            )?;
            w.put_pair(generic::PAIR, "x-example-protocol", b"chat")
        })
    }

    /// The byte-stream records, the round-16 STREAM_FULL/STREAM_WRITABLE arms and a METRIC (passed over)
    /// reach the sink in answer order with their fields.
    #[test]
    fn every_answer_record_reaches_the_sink_in_order() {
        let head = head_with_status(200);
        let trailers = answer(|w| w.put_pair(generic::PAIR, "grpc-status", b"0"));
        let out = answer(|w| {
            part(w, 0, t::WIRE_CONTROL, b"preface")?;
            w.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: 99 })?;
            w.put_metric(1, 0, 1.0, &[])?;
            let sh = StreamHead {
                stream: 3,
                flags: SH_END_STREAM,
                _r: 0,
            };
            w.put_pod_tail(tag::STREAM_HEAD, &sh, head.as_bytes())?;
            let sb = StreamBody {
                stream: 3,
                flags: 0,
                _r: 0,
            };
            w.put_pod_tail(tag::STREAM_BODY, &sb, b"bytes")?;
            w.put_pod_tail(
                tag::STREAM_TRAILERS,
                &StreamFlow { stream: 3 },
                trailers.as_bytes(),
            )?;
            w.put_pod(tag::STREAM_END, &StreamFlow { stream: 3 })?;
            w.put_pod(
                tag::STREAM_RESET,
                &StreamReset {
                    stream: 5,
                    code: 8,
                    flags: t::RESET_NOT_PROCESSED,
                },
            )?;
            w.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: 7 })?;
            w.put_pod(tag::STREAM_FULL, &StreamFlow { stream: 7 })?;
            w.put_pod(tag::STREAM_WRITABLE, &StreamFlow { stream: 9 })?;
            w.put_pod(
                tag::CLOSE,
                &CloseRec {
                    how: CLOSE_ABORT,
                    _r: 0,
                },
            )
        });
        let want = [
            "wire 0 control preface",
            "wake 99",
            "head 3 end=true recs=2",
            "body 3 flags=0 bytes",
            "trailers 3 pairs=1",
            "end 3",
            "reset 5 8 not_processed=true",
            "opened 7",
            "full 7",
            "writable 9",
            "close abort=true",
        ];
        assert_eq!(run(&out, INGEST).expect("a good answer"), want);
    }

    /// C-MSG-FLAGS (adapter arm): MSG_TEXT/MSG_BINARY and MSG_FIN cross a fragmented message unchanged; FIN
    /// alone, TEXT with BINARY, or an unknown bit is FAULT BadRecords.
    #[test]
    fn message_flags_cross_a_fragmented_message() {
        let body = |flags: u32, text: &'static [u8]| {
            move |w: &mut Reply| {
                w.put_pod_tail(
                    tag::STREAM_BODY,
                    &StreamBody {
                        stream: 1,
                        flags,
                        _r: 0,
                    },
                    text,
                )
            }
        };
        let out = answer(|w| {
            body(MSG_TEXT, b"he")(w)?;
            body(MSG_TEXT, b"ll")(w)?;
            body(MSG_TEXT | MSG_FIN, b"o")(w)?;
            body(MSG_BINARY | MSG_FIN, b"z")(w)
        });
        assert_eq!(
            run(
                &out,
                Call::Emit {
                    piece: E_BODY,
                    stream: 1,
                    head: b""
                }
            )
            .expect("a message"),
            [
                "body 1 flags=1 he",
                "body 1 flags=1 ll",
                "body 1 flags=5 o",
                "body 1 flags=6 z"
            ]
        );
        for flags in [MSG_FIN, MSG_TEXT | MSG_BINARY, MSG_TEXT | 8] {
            let out = answer(|w| body(flags, b"x")(w));
            assert_eq!(run(&out, INGEST), Err(GRAMMAR), "flags {flags}");
        }
    }

    /// L9 (round 13): UPGRADE + LEFTOVER is taken only as the whole answer to `emit(E_HEAD)` whose head is
    /// H_STATUS(101); from `ingest`, after a 200 head, after a WRITE, or with anything after it, FAULT.
    #[test]
    fn upgrade_is_taken_only_as_the_answer_to_a_101_head() {
        let switching = head_with_status(101);
        let ok = head_with_status(200);
        let upgrade = answer(|w| {
            w.put_text(tag::UPGRADE, "websocket")?;
            w.put(tag::LEFTOVER, b"first")
        });
        let on_101 = Call::Emit {
            piece: E_HEAD,
            stream: 1,
            head: switching.as_bytes(),
        };
        assert_eq!(
            run(&upgrade, on_101).expect("the commit answer"),
            ["upgrade websocket", "leftover first"]
        );
        let elsewhere = [
            INGEST,
            Call::Begin,
            Call::Emit {
                piece: E_HEAD,
                stream: 1,
                head: ok.as_bytes(),
            },
            Call::Emit {
                piece: E_BODY,
                stream: 1,
                head: switching.as_bytes(),
            },
        ];
        for call in elsewhere {
            assert_eq!(run(&upgrade, call), Err(GRAMMAR));
        }
        let written = answer(|w| {
            part(w, 0, t::WIRE_CONTROL, b"HTTP/1.1 101")?;
            w.put_text(tag::UPGRADE, "websocket")
        });
        let trailing = answer(|w| {
            w.put_text(tag::UPGRADE, "websocket")?;
            w.put(tag::LEFTOVER, b"a")?;
            w.put(tag::LEFTOVER, b"b")
        });
        let stray = answer(|w| w.put(tag::LEFTOVER, b"a"));
        for bad in [&written, &trailing, &stray] {
            assert_eq!(run(bad, on_101), Err(GRAMMAR));
        }
    }

    /// The whole answer is checked before the sink sees an item: a good part before a bad CLOSE gives the
    /// sink nothing, so core never writes a half-answer.
    #[test]
    fn a_bad_answer_gives_the_sink_nothing() {
        let out = answer(|w| {
            part(w, 0, t::WIRE_CONTROL, b"preface")?;
            w.put_pod(tag::CLOSE, &CloseRec { how: 9, _r: 0 })
        });
        let mut items = 0;
        let got = decode(
            Records::new(out.as_bytes()),
            INGEST,
            &mut Wire::new(),
            &mut |_: TransportOut<'_>| items += 1,
        );
        assert_eq!((got, items), (Err(GRAMMAR), 0));
    }

    /// The datagram answers decode with their §8.7 rules: SECURE's tail is exactly its non-zero digest,
    /// PATH_TARGET is one address text, PATH_PROVEN and PATH_BIND have from = 0, SEND_TO knows only
    /// DG_SECURED. D-MEDIA-GENERIC-PATH: the retired check-credential and candidate tags are unknown.
    #[test]
    fn datagram_answers_decode_with_their_rules() {
        let out = answer(|w| {
            w.put_pod_tail(
                tag::SEND_TO,
                &SendTo {
                    path: 2,
                    flags: DG_SECURED,
                },
                b"sealed",
            )?;
            let sec = SecureRec {
                path: 2,
                role: 1,
                alg: 1,
                digest_len: 32,
            };
            w.put_pod_tail(tag::SECURE, &sec, &[0xAB; 32])?;
            w.put_text(tag::PATH_TARGET, "192.0.2.1:4000")?;
            w.put_pod(tag::PATH_PROVEN, &PathReqRec { path: 2, from: 0 })?;
            w.put_text(tag::RENDEZVOUS, "v=0")?;
            w.put_pod(tag::PATH_BIND, &PathReqRec { path: 2, from: 0 })?;
            w.put_pod(tag::PATH_REBIND, &PathReqRec { path: 4, from: 2 })
        });
        assert_eq!(
            run(&out, Call::Other).expect("a good answer"),
            [
                "send 2 secured=true sealed",
                "secure 2 1 1 len=32",
                "target 192.0.2.1:4000",
                "proven 2",
                "rendezvous v=0",
                "bind 2 from=None",
                "bind 4 from=Some(2)",
            ]
        );
        let bad: [Reply; 5] = [
            answer(|w| {
                let sec = SecureRec {
                    path: 2,
                    role: 1,
                    alg: 1,
                    digest_len: 0,
                };
                w.put_pod_tail(tag::SECURE, &sec, b"")
            }),
            answer(|w| {
                let sec = SecureRec {
                    path: 2,
                    role: 1,
                    alg: 1,
                    digest_len: 32,
                };
                w.put_pod_tail(tag::SECURE, &sec, &[0xAB; 31])
            }),
            answer(|w| w.put_pod(tag::PATH_PROVEN, &PathReqRec { path: 2, from: 1 })),
            answer(|w| w.put_pod(tag::PATH_BIND, &PathReqRec { path: 2, from: 1 })),
            answer(|w| w.put_pod_tail(tag::SEND_TO, &SendTo { path: 2, flags: 2 }, b"x")),
        ];
        for (i, out) in bad.iter().enumerate() {
            assert_eq!(run(out, Call::Other), Err(GRAMMAR), "case {i}");
        }
        // The retired connectivity-check items are no answer of this kind any more.
        for gone in [0x0110_u16, 0x0111] {
            let out = answer(|w| w.put_text(gone, "x"));
            assert_eq!(run(&out, Call::Other), Err(Bad::Tag(gone)), "{gone:#06x}");
        }
    }

    /// A tag outside the transport answer table (here the `offer` tag ALPN) is FAULT UnknownTag, not
    /// BadRecords; a reserved field that is not 0 is BadRecords(Reserved).
    #[test]
    fn a_foreign_tag_is_unknown_and_a_reserved_field_is_checked() {
        let alpn = answer(|w| w.put_text(tag::ALPN, "h2"));
        assert_eq!(run(&alpn, INGEST), Err(Bad::Tag(tag::ALPN)));
        assert_eq!(
            Bad::Tag(tag::ALPN).reason(),
            FaultReason::UnknownTag(tag::ALPN)
        );
        let close = answer(|w| {
            w.put_pod(
                tag::CLOSE,
                &CloseRec {
                    how: CLOSE_GRACEFUL,
                    _r: 1,
                },
            )
        });
        assert_eq!(run(&close, INGEST), Err(Bad::Rec(RecErr::Reserved)));
        // A retired record is a fault for ever: the plain write of transport 1 has no meaning in 2.0.
        let write = answer(|w| w.put(0x0100, b"bytes with no label"));
        assert_eq!(run(&write, INGEST), Err(Bad::Tag(0x0100)));
        // And a reset knows one flag only.
        let reset = answer(|w| {
            w.put_pod(
                tag::STREAM_RESET,
                &StreamReset {
                    stream: 5,
                    code: 8,
                    flags: 2,
                },
            )
        });
        assert_eq!(run(&reset, INGEST), Err(GRAMMAR));
    }

    /// C-SCRUB-CUT (transport adapter arm): the port error's text is scrubbed first and cut after, so a secret
    /// at bytes 500..540 leaves no 4-byte run and the text is at most 512 bytes; FAILED keeps its facts and
    /// REFUSED drops them.
    #[test]
    fn the_port_error_text_is_scrubbed_then_cut() {
        const SECRET: &str = "cut-secret-0123456789ABCDEFGHIJKLMNOPQRS";
        let scrub = Scrub::new();
        scrub.register(1, &[SECRET.as_bytes()]);
        let raw = format!("{}{SECRET}{}", "a".repeat(500), "b".repeat(2000));
        let fail = Some((7, raw.as_str()));
        let leaks = |text: &str| {
            SECRET
                .as_bytes()
                .windows(4)
                .any(|run| text.as_bytes().windows(4).any(|have| have == run))
        };
        match shown(Status::FAILED, fail, Some(30), Some(503), None, &scrub) {
            PortError::Failed {
                code,
                text,
                retry_after_s,
                backend_status,
                error,
            } => {
                assert_eq!(
                    (code, retry_after_s, backend_status, error),
                    (7, Some(30), Some(503), None)
                );
                assert!(text.len() <= FAIL_TEXT_SHOWN && !leaks(&text), "{text}");
            }
            other => panic!("FAILED is Failed: {other:?}"),
        }
        match shown(
            Status::REFUSED,
            Some((R_DENIED, raw.as_str())),
            Some(30),
            None,
            None,
            &scrub,
        ) {
            PortError::Refused { code, text, .. } => {
                assert_eq!(code, R_DENIED);
                assert!(text.len() <= FAIL_TEXT_SHOWN && !leaks(&text), "{text}");
            }
            other => panic!("REFUSED is Refused: {other:?}"),
        }
        assert_eq!(
            shown(Status::REFUSED, None, None, None, None, &scrub),
            PortError::Call(CallError::Fault(FaultReason::MissingFail))
        );
    }

    /// C-ALPN (adapter arm): `offer` is asked once per declared side, server first; the cache answers each
    /// side its own list, `defaults` only for ROLE_CLIENT, and nothing for any other role.
    #[test]
    fn alpn_is_cached_per_declared_side() {
        assert!(declared_roles(FB_SERVER | FB_CLIENT | FB_DATAGRAM).eq([ROLE_SERVER, ROLE_CLIENT]));
        assert!(declared_roles(FB_CLIENT).eq([ROLE_CLIENT]));
        assert_eq!(declared_roles(FB_DATAGRAM).count(), 0);
        let mut offers = Offers::default();
        offers.set(
            ROLE_SERVER,
            Offer {
                alpn: Box::new([Box::from("h2"), Box::from("http/1.1")]),
                defaults: Box::default(),
            },
        );
        offers.set(
            ROLE_CLIENT,
            Offer {
                alpn: Box::new([Box::from("http/1.1")]),
                defaults: Box::new([(Box::from("accept"), Box::from("*/*"))]),
            },
        );
        let list = |ids: &[Box<str>]| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
        assert_eq!(list(offers.alpn(ROLE_SERVER)), ["h2", "http/1.1"]);
        assert_eq!(list(offers.alpn(ROLE_CLIENT)), ["http/1.1"]);
        assert!(offers.alpn(ROLE_DATAGRAM).is_empty());
        assert_eq!(offers.defaults(ROLE_CLIENT).len(), 1);
        assert!(offers.defaults(ROLE_SERVER).is_empty());
        assert!(Offers::default().alpn(ROLE_SERVER).is_empty());
    }

    /// L9: every `ConnIn` field reaches the kind's view, `head` (CONN_UPGRADED, CONN_DIAL) included; distinct
    /// lengths catch a dropped or swapped field.
    #[test]
    fn conn_info_carries_every_field() {
        let c = ConnIn {
            role: ROLE_SERVER,
            flags: 4,
            alpn: "h",
            sni: "sn",
            peer: "pee",
            local: "loca",
            tls_peer_cert: b"certs",
            leftover: b"leftov",
            head: b"head-re",
            local_fingerprint: "sha-256 ",
            mono_ns: 11,
        };
        let i = conn_info(&c);
        assert_eq!((i.role, i.flags, i.mono_ns), (ROLE_SERVER, 4, 11));
        assert_eq!(
            [i.alpn.len(), i.sni.len(), i.peer.len(), i.local.len()],
            [1, 2, 3, 4]
        );
        assert_eq!(
            [
                i.tls_peer_cert.len(),
                i.leftover.len(),
                i.head.len(),
                i.local_fingerprint.len()
            ],
            [5, 6, 7, 8]
        );
    }

    /// R6b: EV_PATH and EV_KEYING arguments are one record from the §8.8 encoders; EV_RENDEZVOUS one TEXT.
    #[test]
    fn an_event_argument_is_one_record() {
        let one = |ev: TransportEvent<'_>| {
            let (code, w) = event_arg(&ev).expect("fits");
            let mut recs = Records::new(w.as_bytes());
            let rec = recs.next().expect("one record").expect("framed");
            assert!(recs.next().is_none());
            (code, rec.tag, rec.body.len())
        };
        assert_eq!(
            one(TransportEvent::Path {
                path: 1,
                flags: 8,
                addr: "192.0.2.1:4000"
            }),
            (EV_PATH, tag::EVENT_PATH, 8 + 14)
        );
        assert_eq!(
            one(TransportEvent::Keying {
                path: 1,
                profile: 1,
                material: &[7; 60]
            }),
            (EV_KEYING, tag::EVENT_KEYING, 8 + 60)
        );
        assert_eq!(
            one(TransportEvent::Rendezvous("v=0")),
            (EV_RENDEZVOUS, generic::TEXT, 3)
        );
    }
}
