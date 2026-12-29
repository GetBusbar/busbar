// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed transport adapter (`typed::transport::Transport`) over `kinds::transport` wire records.

use super::transport::Transport;
use super::{Ctx, Fail};
use crate::host::Host;
use crate::plugin::Describe;
use crate::records::{
    Full, Nested, Out, Rec, RecErr, Records, Reply, U32Rec, U64Rec, Writer, tag as generic,
};
use crate::transport::{self as wire, ConnInfo, tag};
use crate::types::{Bytes, Slice};

/// Emit piece bits (`Emit::pieces`): HEAD, BODY, TRAILERS, END (in order), or a control piece.
pub mod piece {
    pub use crate::transport::{
        E_BODY as BODY, E_CLOSE as CLOSE, E_CONSUMED as CONSUMED, E_END as END, E_FLUSH as FLUSH,
        E_HEAD as HEAD, E_IDLE as IDLE, E_PACED as PACED, E_REFUSE as REFUSE,
        E_REFUSE_HEAD_SENT as REFUSE_HEAD_SENT, E_RESET as RESET, E_TOGETHER as TOGETHER,
        E_TRAILERS as TRAILERS, RESET_STALLED, SH_END_STREAM as END_STREAM,
    };
}
/// Message flags of a stream body (`Sink::body`, `Emit::arg` with BODY).
pub mod msg {
    pub use crate::transport::{MSG_BINARY as BINARY, MSG_FIN as FIN, MSG_TEXT as TEXT};
}
/// Why core closes (`Emit::arg` with `piece::CLOSE`), and how a session closes (`Sink::close`).
pub mod close {
    pub use crate::transport::{
        CLOSE_ABORT as ABORT, CLOSE_GRACEFUL as GRACEFUL, CR_DRAIN as DRAIN, CR_NORMAL as NORMAL,
        CR_REVOKED as REVOKED, CR_TIMEOUT as TIMEOUT,
    };
}
/// How a stream's output ends (`Sink::end`), and the class of a part (`Sink::part`).
pub mod end {
    pub use crate::transport::{
        END_FAILED as FAILED, END_FLUSH as FLUSH, END_NO_BODY as NO_BODY, END_SHUTDOWN as SHUTDOWN,
        RESET_NOT_PROCESSED as NOT_PROCESSED, S_MULTIPLEX as MULTIPLEX, WIRE_CONTROL as CONTROL,
        WIRE_PAYLOAD as PAYLOAD,
    };
}
/// Datagram paths: EV_PATH flags, DTLS roles, digest algorithms, the secured flag.
pub mod path {
    pub use crate::transport::{
        DG_SECURED as SECURED, DTLS_CLIENT, DTLS_SERVER, FP_SHA256, FP_SHA384, FP_SHA512,
        PATH_BOUND as BOUND, PATH_DENIED as DENIED, PATH_GONE as GONE, PATH_NEW as NEW,
        PATH_REJECTED as REJECTED, PATH_VERIFIED as VERIFIED,
    };
}
/// URL scheme flags (`Declare::scheme`).
pub mod scheme {
    pub use crate::transport::{SCH_DATAGRAM as DATAGRAM, SCH_TLS as TLS};
}

/// The methods a transport answers (`Declare::methods`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Methods(u64);
impl Methods {
    pub const BEGIN: Methods = Methods(wire::M_BEGIN);
    pub const INGEST: Methods = Methods(wire::M_INGEST);
    pub const EMIT: Methods = Methods(wire::M_EMIT);
    pub const TIMER: Methods = Methods(wire::M_TIMER);
    pub const DATAGRAM: Methods = Methods(wire::M_DATAGRAM);
    pub const EVENT: Methods = Methods(wire::M_EVENT);
    pub const OFFER: Methods = Methods(wire::M_OFFER);
}
impl core::ops::BitOr for Methods {
    type Output = Methods;
    fn bitor(self, o: Methods) -> Methods {
        Methods(self.0 | o.0)
    }
}

/// The sides a transport serves (`Declare::sides`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sides(u64);
impl Sides {
    pub const SERVER: Sides = Sides(wire::FB_SERVER);
    pub const CLIENT: Sides = Sides(wire::FB_CLIENT);
    pub const DATAGRAM: Sides = Sides(wire::FB_DATAGRAM);
}
impl core::ops::BitOr for Sides {
    type Output = Sides;
    fn bitor(self, o: Sides) -> Sides {
        Sides(self.0 | o.0)
    }
}

/// A session's role: accepted, dialled, or a datagram session core bound a port for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
    Datagram,
    Other(u32),
}
impl Role {
    fn of(role: u32) -> Role {
        match role {
            wire::ROLE_SERVER => Role::Server,
            wire::ROLE_CLIENT => Role::Client,
            wire::ROLE_DATAGRAM => Role::Datagram,
            other => Role::Other(other),
        }
    }
}

/// Builder for transport describe records.
pub struct Declare<'d, 'o> {
    d: &'d mut Describe<'o>,
}
impl<'o> Declare<'_, 'o> {
    pub fn methods(&mut self, m: Methods) -> &mut Self {
        self.d.methods(m.0);
        self
    }
    pub fn sides(&mut self, s: Sides) -> &mut Self {
        self.d.facts(s.0);
        self
    }
    pub fn schema(&mut self, json_schema: &'static str) -> &mut Self {
        self.d.schema(json_schema);
        self
    }
    pub fn errors(&mut self, numbers: &'static [u16]) -> &mut Self {
        self.d.errors(numbers);
        self
    }
    /// The protocol name an UPGRADE names this transport by.
    pub fn protocol(&mut self, name: &str) -> &mut Self {
        self.d.item_text(tag::D_PROTOCOL, name);
        self
    }
    /// A core listener slot this instance can serve.
    pub fn listener_slot(&mut self, name: &str) -> &mut Self {
        self.d.item_text(tag::D_LISTENER_SLOT, name);
        self
    }
    /// A URL scheme this transport dials or serves, its default port and `scheme::*` flags.
    pub fn scheme(&mut self, name: &str, default_port: u32, flags: u32) -> &mut Self {
        let mut head = [0u8; 8];
        head[..4].copy_from_slice(&default_port.to_le_bytes());
        head[4..].copy_from_slice(&flags.to_le_bytes());
        self.d.item_parts(tag::D_SCHEME, &[&head, name.as_bytes()]);
        self
    }
    pub fn upgrade_word(&mut self, word: &str) -> &mut Self {
        self.d.item_text(tag::D_UPGRADE_WORD, word);
        self
    }
    /// It frames messages, not a byte stream.
    pub fn messages(&mut self) -> &mut Self {
        self.d.item(tag::D_MESSAGES, &[]);
        self
    }
    pub fn owned_head(&mut self, name: &str) -> &mut Self {
        self.d.item_text(tag::D_OWNED_HEAD, name);
        self
    }
    pub fn idle(&mut self) -> &mut Self {
        self.d.item(tag::D_IDLE, &[]);
        self
    }
    pub fn flush(&mut self) -> &mut Self {
        self.d.item(tag::D_FLUSH, &[]);
        self
    }
    pub fn paced(&mut self) -> &mut Self {
        self.d.item(tag::D_PACED, &[]);
        self
    }
    /// D_ANSWER_SLAB: opt into core 2.3 `ANSWER_SLAB` (`0x0063`) answers.
    #[cfg(feature = "answer-slab")]
    pub fn answer_slab(&mut self) -> &mut Self {
        self.d.item(tag::D_ANSWER_SLAB, &[]);
        self
    }
    /// The generic describe, for an item no word above names (limits, metrics, paths).
    pub fn generic(&mut self) -> &mut Describe<'o> {
        &mut *self.d
    }
}

/// The transport kind's whole describe: the plugin's `declare`, in its own order.
pub fn describe<T: Transport>(d: &mut Describe<'_>) {
    T::declare(&mut Declare { d });
}

/// Connection or datagram session metadata borrowed from core.
#[derive(Clone, Copy)]
pub struct Conn<'a> {
    c: &'a ConnInfo<'a>,
}
impl<'a> Conn<'a> {
    /// The view over a conn record (a plugin's tests build one; core's calls come through the adapter).
    #[doc(hidden)]
    pub fn of(c: &'a ConnInfo<'a>) -> Conn<'a> {
        Conn { c }
    }
    pub fn role(&self) -> Role {
        Role::of(self.c.role)
    }
    /// A server conn core adopted from an UPGRADE: `head` is the upgrade request and the committed 101.
    pub fn upgraded(&self) -> bool {
        self.c.flags & wire::CONN_UPGRADED != 0
    }
    /// A datagram session that will be handed the far end's offer.
    pub fn accepts(&self) -> bool {
        self.c.flags & wire::CONN_ACCEPT != 0
    }
    /// A datagram session that dials: `begin` answers the local offer.
    pub fn dials(&self) -> bool {
        self.c.flags & wire::CONN_DIAL != 0
    }
    /// Connection is carried over TLS (accepted TLS listener, TLS-upgraded connection, or TLS-dialled upstream).
    pub fn tls(&self) -> bool {
        self.c.flags & wire::CONN_TLS != 0
    }
    pub fn alpn(&self) -> &'a str {
        self.c.alpn.get()
    }
    pub fn sni(&self) -> &'a str {
        self.c.sni.get()
    }
    pub fn peer(&self) -> &'a str {
        self.c.peer.get()
    }
    pub fn local(&self) -> &'a str {
        self.c.local.get()
    }
    pub fn tls_peer_cert(&self) -> &'a [u8] {
        self.c.tls_peer_cert.get()
    }
    pub fn leftover(&self) -> &'a [u8] {
        self.c.leftover.get()
    }
    pub fn head(&self) -> Head<'a> {
        Head(self.c.head.get())
    }
    pub fn local_fingerprint(&self) -> &'a str {
        self.c.local_fingerprint.get()
    }
    pub fn mono_ns(&self) -> u64 {
        self.c.mono_ns
    }
}

/// One emit: the stream, the piece set, its argument, the credit, and one borrowed part per piece present.
pub struct Emit<'a> {
    pub stream: u64,
    pub pieces: u32,
    pub arg: u32,
    pub credit: u64,
    parts: Parts<'a>,
}
impl<'a> Emit<'a> {
    pub fn parts(&self) -> Parts<'a> {
        self.parts
    }
    /// The parts as borrowed slices on the caller's stack (at most `N`; pointer copies, no byte copied).
    pub fn lend<const N: usize>(&self) -> ([&'a [u8]; N], usize) {
        let mut lent: [&'a [u8]; N] = [&[]; N];
        let n = self.parts.len().min(N);
        for (slot, part) in lent.iter_mut().zip(self.parts.iter()) {
            *slot = part;
        }
        (lent, n)
    }
}

/// The scatter list of an emit, borrowed in place from core's call.
#[derive(Clone, Copy)]
pub struct Parts<'a>(&'a [Bytes<'a>]);
impl<'a> Parts<'a> {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Part `i`, or empty past the end.
    pub fn get(&self, i: usize) -> &'a [u8] {
        self.0.get(i).map_or(&[], |b| b.get())
    }
    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.0.iter().map(|b| b.get())
    }
}

/// A request or response head (an emit's HEAD part, `Conn::head`), read field by field in place.
#[derive(Clone, Copy)]
pub struct Head<'a>(&'a [u8]);
/// Which field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Name {
    Method,
    Path,
    Authority,
    Scheme,
    Status,
    Pair,
    SealedPair,
    SealedQuery,
    BudgetNs,
    BodyLen,
    Text,
    Other,
}
/// One field: its name and its undecoded value.
#[derive(Clone, Copy)]
pub struct Field<'a> {
    pub name: Name,
    pub value: Value<'a>,
}
/// A field's value, decoded on request (so a field a transport ignores is never judged).
#[derive(Clone, Copy)]
pub struct Value<'a>(Rec<'a>);
/// A head whose fields are not well formed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed(RecErr);
impl From<Malformed> for Fail {
    fn from(m: Malformed) -> Fail {
        Fail::from(m.0)
    }
}
impl From<RecErr> for Malformed {
    fn from(e: RecErr) -> Malformed {
        Malformed(e)
    }
}

impl<'a> Head<'a> {
    /// Read `bytes` (an emit's HEAD part) as a head.
    pub fn of(bytes: &'a [u8]) -> Head<'a> {
        Head(bytes)
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[inline]
    pub fn fields(&self) -> Fields<'a> {
        Fields(Records::new(self.0))
    }
    /// The plain pairs of the head, each name still raw ([`Value::pair_bytes`]); every other field is passed over, a
    /// sealed pair too.
    #[inline]
    pub fn pairs(self) -> impl Iterator<Item = Result<(&'a [u8], &'a [u8]), Malformed>> {
        Records::new(self.0)
            .pairs()
            .map(|pair| pair.map_err(Malformed))
    }
}
/// The fields of a head, in order.
pub struct Fields<'a>(Records<'a>);
impl<'a> Iterator for Fields<'a> {
    type Item = Result<Field<'a>, Malformed>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let rec = match self.0.next()? {
            Ok(rec) => rec,
            Err(e) => return Some(Err(Malformed(e))),
        };
        let name = match rec.tag {
            generic::H_METHOD => Name::Method,
            generic::H_PATH => Name::Path,
            generic::H_AUTHORITY => Name::Authority,
            generic::H_SCHEME => Name::Scheme,
            generic::H_STATUS => Name::Status,
            generic::PAIR => Name::Pair,
            generic::H_SEALED_PAIR => Name::SealedPair,
            generic::H_SEALED_QUERY => Name::SealedQuery,
            generic::H_BUDGET_NS => Name::BudgetNs,
            generic::H_BODY_LEN => Name::BodyLen,
            generic::TEXT => Name::Text,
            _ => Name::Other,
        };
        Some(Ok(Field {
            name,
            value: Value(rec),
        }))
    }
}
impl<'a> Value<'a> {
    pub fn text(&self) -> Result<&'a str, Malformed> {
        Ok(self.0.text()?)
    }
    /// A status (U32 shape).
    pub fn status(&self) -> Result<u32, Malformed> {
        Ok(self.0.pod::<U32Rec>()?.value)
    }
    /// A budget or a length (U64 shape).
    pub fn number(&self) -> Result<u64, Malformed> {
        Ok(self.0.pod::<U64Rec>()?.value)
    }
    #[inline]
    pub fn pair(&self) -> Result<(&'a str, &'a [u8]), Malformed> {
        Ok(self.0.pair()?)
    }
    /// [`Self::pair`] with the name still raw bytes, for a transport that looks a name up before it reads it as text.
    /// The other checks are the same, in the same order; whether the name is UTF-8 is the caller's to ask.
    #[inline]
    pub fn pair_bytes(&self) -> Result<(&'a [u8], &'a [u8]), Malformed> {
        Ok(self.0.pair_bytes()?)
    }
    /// A sealed pair or query: its name and the sealed value's length. `None` unless the name is exactly
    /// the stated length, not empty, and the value is not empty.
    pub fn sealed(&self) -> Option<(&'a [u8], u32)> {
        let body = self.0.body;
        let fixed = body.get(..8)?;
        let name_len = u32::from_le_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
        let len = u32::from_le_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let name = body.get(8..)?;
        (u32::try_from(name.len()).ok()? == name_len && !name.is_empty() && len != 0)
            .then_some((name, len))
    }
    /// The value's bytes as they stand (a TEXT body, a pair's whole body).
    pub fn bytes(&self) -> &'a [u8] {
        self.0.body
    }
}

/// A core-side datagram event.
pub enum Event<'a> {
    /// A path added, verified, bound, gone, rejected or denied (`path::*` flags), and its far address text.
    Path {
        path: u32,
        flags: u32,
        addr: &'a [u8],
    },
    /// Keying material core's DTLS exported on `path`.
    Keying {
        path: u32,
        profile: u32,
        material: &'a [u8],
    },
    /// The far end's session description.
    Rendezvous(&'a [u8]),
    /// An event with no argument record.
    Empty,
    /// An event this version of the transport kind does not name, or a record that is not its own.
    Other,
}
impl<'a> Event<'a> {
    /// An event decoded from its code and argument record as core sends it (a plugin's tests).
    #[doc(hidden)]
    pub fn decode(ev: u32, arg: &'a [u8]) -> Result<Event<'a>, Fail> {
        event(ev, arg)
    }
}

fn event(ev: u32, arg: &[u8]) -> Result<Event<'_>, Fail> {
    let rec = match Records::new(arg).next_rec() {
        Some(Ok(rec)) => rec,
        Some(Err(e)) => return Err(Fail::from(e)),
        None => return Ok(Event::Empty),
    };
    Ok(match ev {
        wire::EV_PATH if rec.tag == tag::EVENT_PATH => {
            let (p, addr) = rec.pod_tail::<wire::PathRec>().map_err(Fail::from)?;
            Event::Path {
                path: p.path,
                flags: p.flags,
                addr,
            }
        }
        wire::EV_KEYING if rec.tag == tag::EVENT_KEYING => {
            let (k, material) = rec.pod_tail::<wire::KeyingRec>().map_err(Fail::from)?;
            Event::Keying {
                path: k.path,
                profile: k.profile,
                material,
            }
        }
        wire::EV_RENDEZVOUS if rec.tag == generic::TEXT => Event::Rendezvous(rec.body),
        _ => Event::Other,
    })
}

/// Answer writer writing directly into core's output buffer.
pub struct Wire<'w, 'o> {
    out: &'w mut Out<'o>,
}
impl Wire<'_, '_> {
    /// True if the host output buffer currently has room for `need` additional bytes without growing.
    #[inline]
    pub fn has_room(&self, need: usize) -> bool {
        self.out.has_room(need)
    }
    /// Ensures room for `need` additional bytes, growing the host output buffer if needed.
    #[inline]
    pub fn room(&mut self, need: usize) -> Result<(), Full> {
        self.out.room(need)
    }
}
/// Answer records a transport keeps for a later answer (owned; appended whole with `Sink::append`).
#[derive(Default)]
pub struct Backlog(Reply);
/// A head or trailer set built ahead of its stream record (owned; written with `Sink::head`/`Sink::trailers`).
#[derive(Default)]
pub struct HeadBuf(Reply);

impl Backlog {
    pub fn new() -> Self {
        Backlog(Reply::new())
    }
    pub fn with_capacity(n: usize) -> Self {
        Backlog(Reply::with_capacity(n))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
}
impl HeadBuf {
    pub fn new() -> Self {
        HeadBuf(Reply::new())
    }
    pub fn with_capacity(n: usize) -> Self {
        HeadBuf(Reply::with_capacity(n))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Read back what was built, as a head.
    pub fn head(&self) -> Head<'_> {
        Head(self.0.as_bytes())
    }
    /// The room one field of `len` body bytes takes (for `with_capacity`).
    pub const fn room(len: usize) -> Option<usize> {
        crate::records::record_size(len)
    }
}

// Equal when their records are equal; Debug shows only the length (the bytes may be a credential).
impl PartialEq for HeadBuf {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes() == other.0.as_bytes()
    }
}
impl Eq for HeadBuf {}
impl core::fmt::Debug for HeadBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("HeadBuf").field(&self.0.len()).finish()
    }
}
impl PartialEq for Backlog {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes() == other.0.as_bytes()
    }
}
impl Eq for Backlog {}
impl core::fmt::Debug for Backlog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Backlog").field(&self.0.len()).finish()
    }
}

/// A head being written in place inside its stream record (`Sink::head_with`, `Sink::trailers_with`).
pub struct HeadOut<'n, 'w>(&'n mut Nested<'w>);

/// Writes head fields: `HeadBuf` and `HeadOut`.
pub trait HeadWrite {
    #[doc(hidden)]
    fn __w(&mut self) -> &mut impl Writer;
    #[inline]
    fn method(&mut self, m: &str) -> Result<(), Full> {
        self.__w().put_text(generic::H_METHOD, m)
    }
    #[inline]
    fn path(&mut self, p: &str) -> Result<(), Full> {
        self.__w().put_text(generic::H_PATH, p)
    }
    #[inline]
    fn authority(&mut self, a: &str) -> Result<(), Full> {
        self.__w().put_text(generic::H_AUTHORITY, a)
    }
    #[inline]
    fn scheme(&mut self, s: &str) -> Result<(), Full> {
        self.__w().put_text(generic::H_SCHEME, s)
    }
    #[inline]
    fn status(&mut self, code: u32) -> Result<(), Full> {
        self.__w()
            .put_pod(generic::H_STATUS, &U32Rec { value: code, _r: 0 })
    }
    #[inline]
    fn pair(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.__w().put_pair(generic::PAIR, name, value)
    }
    #[inline]
    fn text(&mut self, t: &str) -> Result<(), Full> {
        self.__w().put_text(generic::TEXT, t)
    }
}
impl HeadWrite for HeadBuf {
    fn __w(&mut self) -> &mut impl Writer {
        &mut self.0
    }
}
impl HeadWrite for HeadOut<'_, '_> {
    fn __w(&mut self) -> &mut impl Writer {
        &mut *self.0
    }
}
/// Any record writer takes head fields too (a plugin's tests).
impl<W: Writer> HeadWrite for W {
    fn __w(&mut self) -> &mut impl Writer {
        self
    }
}

macro_rules! ta_one { ($($i:item)*) => { $($i)* }; }
ta_one! {
    #[inline] fn stream_rec(stream: u64, flags: u32) -> wire::StreamHead { wire::StreamHead { stream, flags, _r: 0 } }
    #[inline] fn put_wire_part<W: Writer>(w: &mut W, plain: bool, parts: &[&[u8]]) -> Result<(), Full> { if plain { w.put_parts_plain(tag::WIRE_PART, parts) } else { w.put_parts(tag::WIRE_PART, parts) } }
}

/// The answer records a transport writes: `Wire` (this answer) and `Backlog` (a later one).
pub trait Sink {
    #[doc(hidden)]
    fn __w(&mut self) -> &mut impl Writer;

    /// The bytes of the call's input the session consumed (`ingest`, `timer`: exactly one).
    #[inline]
    fn taken(&mut self, n: u32) -> Result<(), Full> {
        self.__w().put_pod(tag::TAKEN, &U32Rec { value: n, _r: 0 })
    }
    /// `begin`'s one statement of what the session is (first after the token).
    #[inline]
    fn session(
        &mut self,
        multiplex: bool,
        stream_window: u32,
        conn_window: u32,
    ) -> Result<(), Full> {
        let flags = if multiplex { wire::S_MULTIPLEX } else { 0 };
        let rec = wire::SessionRec {
            flags,
            stream_window,
            conn_window,
            _r: 0,
        };
        self.__w().put_pod(tag::SESSION, &rec)
    }
    /// Connection bytes of `stream` (0 = the connection), `end::CONTROL` or `end::PAYLOAD`.
    #[inline]
    fn part(&mut self, stream: u64, class: u32, bytes: &[u8]) -> Result<(), Full> {
        self.parts(stream, class, &[bytes])
    }
    /// One part from borrowed pieces, written back to back with no gather copy.
    #[inline]
    fn parts(&mut self, stream: u64, class: u32, pieces: &[&[u8]]) -> Result<(), Full> {
        let mut fixed = [0u8; 16];
        fixed[..8].copy_from_slice(&stream.to_le_bytes());
        fixed[8..12].copy_from_slice(&class.to_le_bytes());
        let plain = class == end::PAYLOAD;
        match pieces {
            [one] => put_wire_part(self.__w(), plain, &[&fixed, *one]),
            [a, b] => put_wire_part(self.__w(), plain, &[&fixed, *a, *b]),
            [a, b, c] => put_wire_part(self.__w(), plain, &[&fixed, *a, *b, *c]),
            many => {
                let mut all: [&[u8]; 8] = [&[]; 8];
                if many.len() >= all.len() {
                    return Err(Full);
                }
                all[0] = &fixed;
                all[1..=many.len()].copy_from_slice(many);
                put_wire_part(self.__w(), plain, &all[..=many.len()])
            }
        }
    }
    /// Where the engine writes bytes `offset..offset+len` of sealed slot `slot` of `stream`.
    #[inline]
    fn sealed(&mut self, stream: u64, slot: u32, offset: u32, len: u32) -> Result<(), Full> {
        let rec = wire::WireSealed {
            stream,
            slot,
            offset,
            len,
            _r: 0,
        };
        self.__w().put_pod(tag::WIRE_SEALED, &rec)
    }
    /// Nothing more names `stream` (`end::FLUSH`, `end::SHUTDOWN`, `end::FAILED`; `arg` = `end::NO_BODY` or 0).
    #[inline]
    fn end(&mut self, stream: u64, how: u32, arg: u32) -> Result<(), Full> {
        self.__w()
            .put_pod(tag::WIRE_END, &wire::WireEnd { stream, how, arg })
    }
    /// A stream's head, built ahead.
    #[inline]
    fn head(&mut self, stream: u64, end_stream: bool, head: &HeadBuf) -> Result<(), Full> {
        let flags = if end_stream { wire::SH_END_STREAM } else { 0 };
        self.__w().put_pod_tail(
            tag::STREAM_HEAD,
            &stream_rec(stream, flags),
            head.0.as_bytes(),
        )
    }
    /// A stream's head, written in place.
    #[inline]
    fn head_with(
        &mut self,
        stream: u64,
        end_stream: bool,
        fill: impl FnOnce(&mut HeadOut<'_, '_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        let flags = if end_stream { wire::SH_END_STREAM } else { 0 };
        self.__w()
            .put_pod_nested(tag::STREAM_HEAD, &stream_rec(stream, flags), |n| {
                fill(&mut HeadOut(n))
            })
    }
    /// A body piece of `stream` (`msg::*` flags, 0 for a byte stream).
    #[inline]
    fn body(&mut self, stream: u64, flags: u32, bytes: &[u8]) -> Result<(), Full> {
        let rec = wire::StreamBody {
            stream,
            flags,
            _r: 0,
        };
        self.__w().put_pod_tail(tag::STREAM_BODY, &rec, bytes)
    }
    #[inline]
    fn stream_end(&mut self, stream: u64) -> Result<(), Full> {
        self.__w()
            .put_pod(tag::STREAM_END, &wire::StreamFlow { stream })
    }
    /// The far end reset `stream` (`flags`: `end::NOT_PROCESSED` or 0).
    #[inline]
    fn reset(&mut self, stream: u64, code: u32, flags: u32) -> Result<(), Full> {
        self.__w().put_pod(
            tag::STREAM_RESET,
            &wire::StreamReset {
                stream,
                code,
                flags,
            },
        )
    }
    #[inline]
    fn trailers(&mut self, stream: u64, pairs: &HeadBuf) -> Result<(), Full> {
        self.__w().put_pod_tail(
            tag::STREAM_TRAILERS,
            &wire::StreamFlow { stream },
            pairs.0.as_bytes(),
        )
    }
    #[inline]
    fn trailers_with(
        &mut self,
        stream: u64,
        fill: impl FnOnce(&mut HeadOut<'_, '_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.__w()
            .put_pod_nested(tag::STREAM_TRAILERS, &wire::StreamFlow { stream }, |n| {
                fill(&mut HeadOut(n))
            })
    }
    #[inline]
    fn opened(&mut self, stream: u64) -> Result<(), Full> {
        self.__w()
            .put_pod(tag::STREAM_OPENED, &wire::StreamFlow { stream })
    }
    #[inline]
    fn full(&mut self, stream: u64) -> Result<(), Full> {
        self.__w()
            .put_pod(tag::STREAM_FULL, &wire::StreamFlow { stream })
    }
    #[inline]
    fn writable(&mut self, stream: u64) -> Result<(), Full> {
        self.__w()
            .put_pod(tag::STREAM_WRITABLE, &wire::StreamFlow { stream })
    }
    #[inline]
    fn busy(&mut self) -> Result<(), Full> {
        self.__w().put(tag::STREAM_BUSY, &[])
    }
    #[inline]
    fn no_new_streams(&mut self) -> Result<(), Full> {
        self.__w().put(tag::NO_NEW_STREAMS, &[])
    }
    #[inline]
    fn wake_at(&mut self, mono_ns: u64) -> Result<(), Full> {
        self.__w().put_pod(tag::WAKE_AT, &wire::WakeAt { mono_ns })
    }
    /// The session ends (`close::GRACEFUL`, `close::ABORT`).
    #[inline]
    fn close(&mut self, how: u32) -> Result<(), Full> {
        self.__w()
            .put_pod(tag::CLOSE, &wire::CloseRec { how, _r: 0 })
    }
    /// Hand the connection to `protocol`'s transport.
    #[inline]
    fn upgrade(&mut self, protocol: &str) -> Result<(), Full> {
        self.__w().put_text(tag::UPGRADE, protocol)
    }
    #[inline]
    fn leftover(&mut self, bytes: &[u8]) -> Result<(), Full> {
        self.__w().put(tag::LEFTOVER, bytes)
    }
    /// One ALPN id this side offers (`offer`).
    #[inline]
    fn alpn(&mut self, id: &str) -> Result<(), Full> {
        self.__w().put_text(tag::ALPN, id)
    }
    /// One default head line of the dialling side (`offer`, after the ALPN ids).
    #[inline]
    fn line(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.__w().put_pair(generic::PAIR, name, value)
    }
    /// A datagram to `path` (`flags`: `path::SECURED` or 0).
    #[inline]
    fn send_to(&mut self, path: u32, flags: u32, bytes: &[u8]) -> Result<(), Full> {
        self.__w()
            .put_pod_tail(tag::SEND_TO, &wire::SendTo { path, flags }, bytes)
    }
    /// Run DTLS on `path` as `role`, accepting only a far certificate whose `alg` digest is `digest`.
    #[inline]
    fn secure(&mut self, path: u32, role: u32, alg: u32, digest: &[u8]) -> Result<(), Full> {
        let digest_len = u32::try_from(digest.len()).map_err(|_| Full)?;
        let rec = wire::SecureRec {
            path,
            role,
            alg,
            digest_len,
        };
        self.__w().put_pod_tail(tag::SECURE, &rec, digest)
    }
    /// The local session description.
    #[inline]
    fn rendezvous(&mut self, text: &[u8]) -> Result<(), Full> {
        self.__w().put(tag::RENDEZVOUS, text)
    }
    #[inline]
    fn path_bind(&mut self, path: u32) -> Result<(), Full> {
        self.__w()
            .put_pod(tag::PATH_BIND, &wire::PathReqRec { path, from: 0 })
    }
    #[inline]
    fn path_rebind(&mut self, path: u32, from: u32) -> Result<(), Full> {
        self.__w()
            .put_pod(tag::PATH_REBIND, &wire::PathReqRec { path, from })
    }
    /// A far address (`ip:port`) the session wants to reach.
    #[inline]
    fn path_target(&mut self, addr: &str) -> Result<(), Full> {
        self.__w().put_text(tag::PATH_TARGET, addr)
    }
    #[inline]
    fn path_proven(&mut self, path: u32) -> Result<(), Full> {
        self.__w()
            .put_pod(tag::PATH_PROVEN, &wire::PathReqRec { path, from: 0 })
    }
    /// Every record of `backlog`, appended whole or not at all.
    #[inline]
    fn append(&mut self, backlog: &Backlog) -> Result<(), Full> {
        self.__w().put_records(&backlog.0)
    }
    /// Writes a core 2.3 `AnswerSlab` atomically into this sink.
    #[cfg(feature = "answer-slab")]
    #[inline]
    fn write_slab(&mut self, slab: &crate::slab::SlabBuilder<'_>) -> Result<(), Full> {
        self.__w().__put_slab(slab)
    }
}
impl Sink for Wire<'_, '_> {
    fn __w(&mut self) -> &mut impl Writer {
        &mut *self.out
    }
}
impl Sink for Backlog {
    /// Kept bytes are a payload or a credential in the plugin's own memory: wiped as they grow and drop.
    fn __w(&mut self) -> &mut impl Writer {
        self.0.mark_secret();
        &mut self.0
    }
}
/// Any record writer is a sink too, so a plugin's tests can drive its framing into a plain record buffer and read it back.
impl<W: Writer> Sink for W {
    fn __w(&mut self) -> &mut impl Writer {
        self
    }
}

#[cfg(feature = "memio")]
impl crate::memio::records::RecordPut for Wire<'_, '_> {
    type Full = Full;
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        Writer::put_parts(&mut *self.out, tag, parts)
    }
}
#[cfg(feature = "memio")]
impl crate::memio::records::RecordPut for Backlog {
    type Full = Full;
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        Writer::put_parts(Sink::__w(self), tag, parts)
    }
}

#[inline]
pub fn begin<T: Transport>(
    p: &T,
    h: &Host,
    conn: &ConnInfo<'_>,
    out: &mut Out<'_>,
) -> Result<T::Session, Fail> {
    p.begin(Ctx::new(h), &Conn { c: conn }, &mut Wire { out })
}
#[inline]
pub fn ingest<T: Transport>(
    p: &T,
    h: &Host,
    s: &mut T::Session,
    rx: Bytes<'_>,
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    p.ingest(Ctx::new(h), s, rx.get(), &mut Wire { out })
}
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn emit<T: Transport>(
    p: &T,
    h: &Host,
    s: &mut T::Session,
    stream: u64,
    pieces: u32,
    arg: u32,
    credit: u64,
    parts: Slice<'_, Bytes<'_>>,
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    let e = Emit {
        stream,
        pieces,
        arg,
        credit,
        parts: Parts(parts.get()),
    };
    p.emit(Ctx::new(h), s, &e, &mut Wire { out })
}
#[inline]
pub fn timer<T: Transport>(
    p: &T,
    h: &Host,
    s: &mut T::Session,
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    p.timer(Ctx::new(h), s, &mut Wire { out })
}
#[inline]
pub fn datagram<T: Transport>(
    p: &T,
    h: &Host,
    s: &mut T::Session,
    path: u32,
    flags: u32,
    dg: Bytes<'_>,
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    p.datagram(Ctx::new(h), s, path, flags, dg.get(), &mut Wire { out })
}
#[inline]
pub fn event_of<T: Transport>(
    p: &T,
    h: &Host,
    s: &mut T::Session,
    ev: u32,
    arg: Bytes<'_>,
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    p.event(Ctx::new(h), s, event(ev, arg.get()), &mut Wire { out })
}
#[inline]
pub fn offer<T: Transport>(p: &T, h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
    p.offer(Ctx::new(h), Role::of(role), &mut Wire { out })
}

/// `typed_plugin!(Transport, T, ..)`'s kind arm: the legacy transport trait over the typed one.
#[doc(hidden)]
#[macro_export]
macro_rules! __typed_transport {
    ($T:ty) => {
        impl $crate::Transport for $T {
            type Session = <$T as $crate::typed::transport::Transport>::Session;
            fn begin(
                &self,
                h: &$crate::__wire::host::Host,
                conn: &$crate::transport::ConnInfo<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<Self::Session, $crate::__wire::fail::Fail> {
                $crate::typed::transport_adapter::begin(self, h, conn, out)
            }
            fn ingest(
                &self,
                h: &$crate::__wire::host::Host,
                s: &mut Self::Session,
                bytes: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::transport_adapter::ingest(self, h, s, bytes, out)
            }
            fn emit(
                &self,
                h: &$crate::__wire::host::Host,
                s: &mut Self::Session,
                stream: u64,
                pieces: u32,
                arg: u32,
                credit: u64,
                parts: $crate::__wire::types::Slice<'_, $crate::__wire::types::Bytes<'_>>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::transport_adapter::emit(
                    self, h, s, stream, pieces, arg, credit, parts, out,
                )
            }
            fn timer(
                &self,
                h: &$crate::__wire::host::Host,
                s: &mut Self::Session,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::transport_adapter::timer(self, h, s, out)
            }
            fn datagram(
                &self,
                h: &$crate::__wire::host::Host,
                s: &mut Self::Session,
                path: u32,
                flags: u32,
                bytes: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::transport_adapter::datagram(self, h, s, path, flags, bytes, out)
            }
            fn event(
                &self,
                h: &$crate::__wire::host::Host,
                s: &mut Self::Session,
                ev: u32,
                arg: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::transport_adapter::event_of(self, h, s, ev, arg, out)
            }
            fn offer(
                &self,
                h: &$crate::__wire::host::Host,
                role: u32,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::transport_adapter::offer(self, h, role, out)
            }
        }
    };
}

#[cfg(all(test, feature = "host"))]
mod wire_room_tests {
    use super::*;
    use crate::ffi::host::{OpenAnswer, OutLease};
    use crate::ffi::image::Admitted;
    use crate::ffi::kind as marker;
    use crate::host_side::host_vt::{TestCrypto, host as test_host};
    use crate::typed::Plugin;

    static TEST_HOST: Host = test_host::<TestCrypto>();

    struct RoomProbeTransport;

    impl Plugin for RoomProbeTransport {
        const SCHEMA: &'static str = "{}";
        fn open(_cx: Ctx<'static>, _settings: &[u8]) -> Result<Self, Fail> {
            Ok(Self)
        }
    }

    impl Transport for RoomProbeTransport {
        type Session = ();

        fn declare(d: &mut Declare<'_, '_>) {
            d.methods(Methods::BEGIN | Methods::OFFER)
                .sides(Sides::SERVER);
        }

        fn begin(
            &self,
            _cx: Ctx<'_>,
            _conn: &Conn<'_>,
            out: &mut Wire<'_, '_>,
        ) -> Result<(), Fail> {
            out.session(false, 0, 0).map_err(|_| Fail::unsupported())
        }

        fn offer(&self, _cx: Ctx<'_>, _role: Role, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
            // Initial lease is 64 bytes with max 256 bytes.
            assert!(out.has_room(64));
            assert!(!out.has_room(65));
            // Reserve 160 bytes: must grow via host_grow without mutating committed records.
            out.room(160).map_err(|_| Fail::unsupported())?;
            assert!(out.has_room(160));
            // Exceeding max_out (256) returns Err(Full) without corrupting subsequent writes.
            assert!(out.room(512).is_err());
            out.alpn("http/1.1").map_err(|_| Fail::unsupported())?;
            Ok(())
        }
    }

    crate::typed_plugin!(Transport, RoomProbeTransport);

    #[test]
    fn wire_has_room_and_room_grow_without_probe_writes() {
        let img = Admitted::linked(&PLUGIN).expect("linked transport");
        let mut open_lease = OutLease::new(vec![0; 256], 256).expect("open lease");
        let OpenAnswer::Done(status, Some(inst)) =
            img.open::<marker::Transport>(&TEST_HOST, Vec::new(), 0, &mut open_lease)
        else {
            panic!("transport open failed");
        };
        assert_eq!(status, crate::ffi::Status::OK);

        // Offer with 64-byte initial capacity and 256-byte max exercises both has_room and room grow.
        let mut lease = OutLease::new(vec![0; 64], 256).expect("offer lease");
        let status = wire::pack::offer(0, wire::ROLE_SERVER, |call| {
            inst.call(wire::slot::offer, call, &mut lease)
        });
        assert_eq!(status, crate::ffi::Status::OK);
        let records = lease.with_answer(|raw| {
            Records::new(raw)
                .filter_map(Result::ok)
                .filter(|r| r.tag == tag::ALPN)
                .filter_map(|r| r.text().ok().map(str::to_owned))
                .collect::<Vec<_>>()
        });
        assert_eq!(records, vec!["http/1.1".to_owned()]);
    }
}
