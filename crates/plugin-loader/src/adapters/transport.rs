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
use busbar_plugin_sdk::host_side::codec::transport::{
    decode, encode_rendezvous, sealed_lengths, Bad, Call,
};
use busbar_plugin_sdk::host_side::out_bufs::{sync_out, HostOut};
use busbar_plugin_sdk::host_side::scrub::{fail_text, Scrub};
use busbar_plugin_sdk::records::Reply;
use busbar_plugin_sdk::transport::{
    self as t, ConnInfo, DG_SECURED, EV_KEYING, EV_PATH, EV_RENDEZVOUS, E_HEAD, FB_CLIENT,
    FB_SERVER, ROLE_CLIENT, ROLE_SERVER,
};
use busbar_plugin_sdk::types::{Bytes, Status, Str};
use busbar_plugin_sdk::wire::Wire;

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
    /// SDK rc.2: the instance's ledger door (its D_LEDGER things); `None` = it declared none. A transport
    /// carries connections, never one request: its rows are unattributed (`LedgerKey::NONE`).
    ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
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
        Self::open_recording(proxy, errors, protocols, listener_slots, None, None)
    }

    pub(crate) fn open_recording(
        proxy: Proxy,
        errors: &'static ErrorBook,
        protocols: Box<[Box<str>]>,
        listener_slots: Box<[Box<str>]>,
        metrics: Option<std::sync::Arc<busbar_ports::metric::InstanceMetrics>>,
        ledger: Option<std::sync::Arc<busbar_ports::ledger::InstanceLedger>>,
    ) -> Result<Self, PortError> {
        let (facts, max_out) = {
            let inst = proxy.instance();
            (inst.facts, inst.max_out)
        };
        let mut adapter = TransportAdapter {
            proxy,
            metrics,
            ledger,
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

    fn sinks(&self) -> super::Sinks<'_> {
        super::Sinks {
            metrics: self.metrics.as_deref(),
            ledger: self.ledger.as_deref(),
            key: busbar_ports::ledger::LedgerKey::NONE,
        }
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
            super::accepted(&a, self.sinks(), offer)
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
        super::accepted(a, self.sinks(), ())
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
            encode_rendezvous(&mut w, description)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::fail::refused::R_DENIED;
    use busbar_plugin_sdk::host_side::scrub::FAIL_TEXT_SHOWN;
    use busbar_plugin_sdk::records::{tag as generic, Records};
    use busbar_plugin_sdk::transport::{tag, FB_DATAGRAM, ROLE_DATAGRAM};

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
