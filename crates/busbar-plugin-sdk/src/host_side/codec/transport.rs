// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's half of the transport kind's records (see [`super`]): the `offer` answer, the describe items, the
//! one-record `emit`/`event` arguments core writes, and the whole answer grammar of a session call (`decode`).

use std::collections::VecDeque;

use crate::fail::FaultReason;
use crate::host_side::answer::{Answer, Refusal, Unwalked};
use crate::records::{Full, Rec, RecErr, Records, U32Rec, Writer, tag as generic};
use crate::transport::{
    self as t, CLOSE_ABORT, CLOSE_GRACEFUL, DG_SECURED, E_HEAD, KeyingRec, MSG_BINARY, MSG_FIN,
    MSG_TEXT, PathRec, ROLE_CLIENT, ROLE_SERVER, SH_END_STREAM, tag,
};
use crate::wire::{Breach, Wire};

/// The HTTP status of the one head an UPGRADE may answer (RFC 9110 §15.2.2).
pub const SWITCHING_PROTOCOLS: u32 = 101;

/// The most ALPN ids, and the most default lines, one `offer` answer may carry (§8.7).
pub const OFFER_MAX: usize = 8;
/// An ALPN protocol id is 1..=255 bytes (RFC 7301 §3.1).
pub const ALPN_MAX: usize = 255;

/// Validate and own the native initial-listener declarations before an instance can be selected.
/// Other descriptor items are not interpreted here; slots are exact, case-sensitive configuration names.
pub fn decode_listener_slots<'a>(
    facts: u64,
    items: impl IntoIterator<Item = (u16, &'a [u8])>,
) -> Result<Box<[Box<str>]>, RecErr> {
    let mut slots: Vec<Box<str>> = Vec::new();
    for (item, bytes) in items {
        if item != tag::D_LISTENER_SLOT {
            continue;
        }
        let slot = core::str::from_utf8(bytes).map_err(|_| RecErr::Utf8)?;
        if slots.len() == 64
            || slot.is_empty()
            || slot.len() > 128
            || !slot
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || slots.iter().any(|prior| prior.as_ref() == slot)
            || facts & crate::transport::FB_SERVER == 0
            || facts & crate::transport::FB_DATAGRAM != 0
        {
            return Err(RecErr::Size);
        }
        slots.push(slot.into());
    }
    Ok(slots.into())
}

/// 1.6 growth (E01, DESIGN-REFINE R9): decode and judge the D_SCHEME, D_UPGRADE_WORD, D_MESSAGES,
/// D_OWNED_HEAD and D_IDLE items. Refused (DescribeInvalid at the caller): a port of 0, a scheme outside
/// `[a-z][a-z0-9+.-]{0,31}` or stated twice, unknown SCH_* flags, more than 8 schemes, more than 4 upgrade
/// words, a word stated twice or not a 1..=64-byte HTTP token, more than one D_MESSAGES or one with a body, more than 16
/// owned fields, a field stated twice or not lowercase `[a-z0-9-]{1,128}`, more than one D_IDLE or one with
/// a body.
pub fn decode_declares<'a>(
    items: impl IntoIterator<Item = (u16, &'a [u8])>,
) -> Result<TransportDeclares, RecErr> {
    use crate::transport::{SCH_DATAGRAM, SCH_TLS, SchemeRec};
    use zerocopy::FromBytes as _;
    let mut schemes: Vec<DeclaredScheme> = Vec::new();
    let mut words: Vec<Box<str>> = Vec::new();
    let mut owned: Vec<Box<str>> = Vec::new();
    let mut messages = false;
    let mut idle = false;
    let (mut flush, mut paced) = (false, false);
    let bad = |ok: bool| if ok { Ok(()) } else { Err(RecErr::Size) };
    for (item, bytes) in items {
        match item {
            tag::D_SCHEME => {
                bad(bytes.len() > core::mem::size_of::<SchemeRec>())?;
                // The sdk's SchemeRec, then the scheme text.
                let (rec, scheme) = SchemeRec::read_from_prefix(bytes).map_err(|_| RecErr::Size)?;
                let scheme = core::str::from_utf8(scheme).map_err(|_| RecErr::Utf8)?;
                let b = scheme.as_bytes();
                bad(rec.default_port != 0
                    && rec.default_port <= 65_535
                    && rec.flags & !(SCH_TLS | SCH_DATAGRAM) == 0
                    && (1..=32).contains(&b.len())
                    && b[0].is_ascii_lowercase()
                    && b.iter().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || b"+.-".contains(c)
                    })
                    && schemes.len() < 8
                    && !schemes.iter().any(|s| s.scheme.as_ref() == scheme))?;
                schemes.push(DeclaredScheme {
                    scheme: scheme.into(),
                    default_port: rec.default_port as u16,
                    tls: rec.flags & SCH_TLS != 0,
                    datagram: rec.flags & SCH_DATAGRAM != 0,
                });
            }
            tag::D_UPGRADE_WORD => {
                let word = core::str::from_utf8(bytes).map_err(|_| RecErr::Utf8)?;
                // An HTTP token (RFC 9110 §5.6.2), compared case-insensitively, so held lowercase.
                let tchar = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c);
                bad((1..=64).contains(&word.len())
                    && word.bytes().all(tchar)
                    && words.len() < 4
                    && !words.iter().any(|w| w.eq_ignore_ascii_case(word)))?;
                words.push(word.to_ascii_lowercase().into());
            }
            tag::D_MESSAGES => {
                bad(bytes.is_empty() && !messages)?;
                messages = true;
            }
            tag::D_OWNED_HEAD => {
                let field = core::str::from_utf8(bytes).map_err(|_| RecErr::Utf8)?;
                bad((1..=128).contains(&field.len())
                    && field
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                    && owned.len() < 16
                    && !owned.iter().any(|f| f.as_ref() == field))?;
                owned.push(field.into());
            }
            tag::D_IDLE => {
                bad(bytes.is_empty() && !idle)?;
                idle = true;
            }
            tag::D_FLUSH => {
                bad(bytes.is_empty() && !flush)?;
                flush = true;
            }
            tag::D_PACED => {
                bad(bytes.is_empty() && !paced)?;
                paced = true;
            }
            _ => {}
        }
    }
    Ok(TransportDeclares {
        schemes: schemes.into(),
        upgrade_words: words.into(),
        messages,
        owned_head: owned.into(),
        idle,
        flush,
        paced,
    })
}

pub fn encode_path(w: &mut impl Writer, path: u32, flags: u32, addr: &str) -> Result<(), Full> {
    w.put_pod_tail(tag::EVENT_PATH, &PathRec { path, flags }, addr.as_bytes())
}

pub fn encode_keying(
    w: &mut impl Writer,
    path: u32,
    profile: u32,
    material: &[u8],
) -> Result<(), Full> {
    w.put_pod_tail(tag::EVENT_KEYING, &KeyingRec { path, profile }, material)
}

/// Round 9: the `offer` answer (ALPN*, each 1..=255 bytes, at most 8). Round 22: then, for ROLE_CLIENT only,
/// PAIR* (at most 8, names lowercase token characters, values without CR/LF) as `defaults`; anything else,
/// or PAIR for ROLE_SERVER, BadRecords.
///
/// W1-A11: every grammar breach (role, tag, order, count, length, charset) is `RecErr::Size`, never
/// `RecErr::Unknown`, because §8.7 makes any other tag BadRecords, not UnknownTag. Text that is not UTF-8 is
/// `RecErr::Utf8`, and a framing error is returned as the reader gave it. A METRIC record (allowed in any OK
/// answer, §3) is passed over; `decode_metrics` reads it.
pub fn decode_offer(a: &Answer<'_>, role: u32) -> Result<Offer, RecErr> {
    offer_from(a.records(), role)
}

pub struct Offer {
    pub alpn: Box<[Box<str>]>,
    pub defaults: Box<[(Box<str>, Box<str>)]>,
}

/// `decode_offer` over the answer's records (the seam the tests drive, since only W1-H1 builds an `Answer`).
fn offer_from(recs: Records<'_>, role: u32) -> Result<Offer, RecErr> {
    if role != ROLE_SERVER && role != ROLE_CLIENT {
        return Err(RecErr::Size);
    }
    let mut alpn: Vec<Box<str>> = Vec::new();
    let mut defaults: Vec<(Box<str>, Box<str>)> = Vec::new();
    for rec in recs {
        let rec = rec?;
        match rec.tag {
            generic::METRIC | generic::LEDGER | generic::LEDGER_UNREAD => {}
            tag::ALPN if defaults.is_empty() && alpn.len() < OFFER_MAX => {
                let id = rec.text()?;
                if id.is_empty() || id.len() > ALPN_MAX {
                    return Err(RecErr::Size);
                }
                alpn.push(Box::from(id));
            }
            generic::PAIR if role == ROLE_CLIENT && defaults.len() < OFFER_MAX => {
                let (name, value) = rec.pair()?;
                let value = core::str::from_utf8(value).map_err(|_| RecErr::Utf8)?;
                if !is_default_name(name) || value.contains(['\r', '\n']) {
                    return Err(RecErr::Size);
                }
                defaults.push((Box::from(name), Box::from(value)));
            }
            _ => return Err(RecErr::Size),
        }
    }
    Ok(Offer {
        alpn: alpn.into(),
        defaults: defaults.into(),
    })
}

/// A default line's name: one or more RFC 9110 token characters, no uppercase letter.
fn is_default_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
}

/// 1.6 growth (E01, DESIGN-REFINE R9): one URL scheme a transport declared (D_SCHEME).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredScheme {
    pub scheme: Box<str>,
    pub default_port: u16,
    pub tls: bool,
    pub datagram: bool,
}

/// 1.6 growth: what one transport image declares about its wire, decoded and judged once at open
/// (`codec::transport::decode_declares`): its schemes, upgrade words, whether it frames messages, the head
/// fields it owns on upgrade, and whether it takes the idle notice. Core builds its scheme and carrier tables
/// from these, never from literals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportDeclares {
    pub schemes: Box<[DeclaredScheme]>,
    pub upgrade_words: Box<[Box<str>]>,
    pub messages: bool,
    pub owned_head: Box<[Box<str>]>,
    /// The image stated D_IDLE: core may send it `emit(0, E_IDLE)`.
    pub idle: bool,
    /// The image stated D_FLUSH: core may send it `emit(stream, E_FLUSH)`; to any other it makes no flush call.
    pub flush: bool,
    /// The image stated D_PACED: core may send it E_PACED beside E_BODY; to any other the body goes without it.
    pub paced: bool,
}

pub enum TransportOut<'o> {
    /// Write these bytes; they belong to `stream` (0 = the connection). `payload`: a body byte the
    /// engine gave for that stream, one for one; else control (heads, framing, trailers, settings).
    WirePart {
        stream: u64,
        payload: bool,
        bytes: &'o [u8],
    },
    /// Write bytes `offset..offset + len` of the engine's sealed value `slot` of `stream` here, in
    /// order with the parts around it. The transport never held the value.
    WireSealed {
        stream: u64,
        slot: u32,
        offset: u32,
        len: u32,
    },
    /// Nothing more will name `stream`. `how` = END_FLUSH, END_SHUTDOWN or END_FAILED; `arg` =
    /// END_NO_BODY or 0 on a successful end, an opaque protocol diagnostic on END_FAILED.
    WireEnd {
        stream: u64,
        how: u32,
        arg: u32,
    },
    /// `begin`'s statement of what the session is: whether it carries several streams at once and, if
    /// so, the bytes of inbound body the engine can be made to hold for one stream and for the
    /// connection. The engine never compares a protocol name to learn any of this.
    Session {
        multiplex: bool,
        stream_window: u32,
        conn_window: u32,
    },
    /// The answer of an `emit` that asked a dialled session to open a stream when it can carry no
    /// more now: nothing was taken; the engine uses another connection or waits.
    StreamBusy,
    /// The session will open no further stream; the streams it carries go on.
    NoNewStreams,
    Close {
        abort: bool,
    },
    WakeAt(u64),
    Upgrade {
        protocol: &'o str,
    },
    Leftover(&'o [u8]),
    StreamHead {
        stream: u64,
        end_stream: bool,
        head: Records<'o>,
    },
    StreamBody {
        stream: u64,
        flags: u32,
        bytes: &'o [u8],
    },
    StreamEnd(u64),
    /// `not_processed`: the far end guarantees it did not act on the stream, so the engine may send
    /// the request once more on another connection, recorded, never silently.
    StreamReset {
        stream: u64,
        code: u32,
        not_processed: bool,
    },
    StreamTrailers {
        stream: u64,
        pairs: Records<'o>,
    },
    StreamOpened(u64),
    StreamFull(u64),
    StreamWritable(u64),
    SendTo {
        path: u32,
        secured: bool,
        bytes: &'o [u8],
    },
    /// SECURE: run DTLS on `path` and accept only a far end whose certificate digest under `alg` (FP_*) is
    /// `peer_fingerprint` (§8.7); the connector enforces it before EV_KEYING.
    Secure {
        path: u32,
        role: u32,
        alg: u32,
        peer_fingerprint: &'o [u8],
    },
    Rendezvous(&'o str),
    /// PATH_TARGET (D-MEDIA-GENERIC-PATH): one far address (`ip:port`) the session wants to reach; the connector
    /// judges it with the egress guard before a path id exists or any byte is sent (EV_PATH NEW or DENIED).
    PathTarget(&'o str),
    /// PATH_PROVEN (D-MEDIA-GENERIC-PATH): the session's own reachability proof passed on `path`; the connector
    /// accepts it only when it has itself heard a datagram from that path's address on the session's port since
    /// the path was made (EV_PATH VERIFIED), else PATH_REJECTED.
    PathProven {
        path: u32,
    },
    /// PATH_BIND (from = None) / PATH_REBIND (from = Some(old)).
    PathBind {
        path: u32,
        from: Option<u32>,
    },
    /// TAKEN (interface move row 18): the bytes of the `ingest` input the session consumed (0 for a
    /// `timer`). The adapter judged that the answer states it exactly once and within the input; what
    /// the session left is the connector's to keep or to close on.
    Taken(u32),
}

/// The length of each sealed value a head declares, in slot order (the position of each H_SEALED_PAIR
/// or H_SEALED_QUERY record among the head's sealed records). Handed to `f` from this stack: a head
/// with more sealed values than fit inline spills to the heap, once, for that call.
pub fn sealed_lengths(head: &[u8], f: impl FnOnce(&[u32])) -> Result<(), RecErr> {
    use crate::vocab::head1::{SealedPairRec, tag as h};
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

/// Inline capacity of [`TransportBatch`]: up to 32 decoded items sit on the stack with zero heap
/// allocation (matching `codec::plane::answer::HELD`); longer answers spill into `overflow`.
pub const HELD: usize = 32;

/// A validated, single-pass decoded batch of transport outputs borrowing the answer buffer.
/// Whole-or-nothing: a batch is returned only after every record, grammar rule and `Wire` check
/// passes. Callers can peek/coalesce adjacent items (e.g. `StreamBody` + `StreamEnd`) without
/// copying payloads, and materialize remaining unconsumed items into owned form via
/// [`TransportBatch::into_owned_remaining`] before an `.await` / cancellation boundary.
pub struct TransportBatch<'o> {
    inline: [Option<TransportOut<'o>>; HELD],
    inline_len: usize,
    overflow: VecDeque<TransportOut<'o>>,
    pos: usize,
}

impl core::fmt::Debug for TransportBatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TransportBatch {{ remaining: {} }}", self.len())
    }
}

impl<'o> TransportBatch<'o> {
    pub const fn empty() -> Self {
        Self {
            inline: [const { None }; HELD],
            inline_len: 0,
            overflow: VecDeque::new(),
            pos: 0,
        }
    }

    fn push(&mut self, item: TransportOut<'o>) {
        if let Some(slot) = self.inline.get_mut(self.inline_len) {
            *slot = Some(item);
            self.inline_len += 1;
        } else {
            self.overflow.push_back(item);
        }
    }

    /// Remaining unconsumed items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inline_len.saturating_sub(self.pos) + self.overflow.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow the next unconsumed item without advancing.
    #[must_use]
    pub fn peek(&self) -> Option<&TransportOut<'o>> {
        if self.pos < self.inline_len {
            self.inline.get(self.pos).and_then(Option::as_ref)
        } else {
            self.overflow.front()
        }
    }

    /// Cancellation-safe owned fallback: drain all remaining unconsumed items into `out` via `map`
    /// so the caller can drop the borrow of the `HostOut` buffer across an `.await` or cancellation.
    pub fn into_owned_remaining<T>(
        &mut self,
        mut map: impl FnMut(TransportOut<'o>) -> Option<T>,
        out: &mut Vec<T>,
    ) {
        for item in self.by_ref() {
            if let Some(owned) = map(item) {
                out.push(owned);
            }
        }
    }
}

impl Default for TransportBatch<'_> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<'o> Iterator for TransportBatch<'o> {
    type Item = TransportOut<'o>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos < self.inline_len {
            let idx = self.pos;
            self.pos += 1;
            self.inline.get_mut(idx).and_then(Option::take)
        } else {
            self.overflow.pop_front()
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.len();
        (len, Some(len))
    }
}

impl ExactSizeIterator for TransportBatch<'_> {}
impl core::iter::FusedIterator for TransportBatch<'_> {}

/// Why decoding a deferred OK transport answer (`Unwalked`) failed: a generic envelope fault
/// (which outranks transport faults, matching `Answer::parse` + `decode`) or a transport fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeUnwalkedErr {
    Envelope(FaultReason),
    Transport(Bad),
}

impl DecodeUnwalkedErr {
    pub fn reason(self) -> FaultReason {
        match self {
            DecodeUnwalkedErr::Envelope(reason) => reason,
            DecodeUnwalkedErr::Transport(bad) => bad.reason(),
        }
    }
}

/// Validates and decodes an OK transport answer in ONE pass into a bounded borrowed
/// [`TransportBatch`]. Whole-or-nothing: a bad answer returns `Err` and yields no items.
pub fn decode_batch<'o>(
    recs: Records<'o>,
    call: Call<'_>,
    wire: &mut Wire,
) -> Result<TransportBatch<'o>, Bad> {
    // An answer with no records has nothing to check and nothing to deliver; only `begin` (its
    // SESSION statement), `ingest` and `timer` (their TAKEN) must speak.
    if recs.rest().is_empty() && !matches!(call, Call::Begin) && call.input().is_none() {
        return Ok(TransportBatch::empty());
    }
    let mut batch = TransportBatch::empty();
    walk(recs, call, wire, &mut batch)?;
    Ok(batch)
}

/// Fuses all three transport FFI answer walks (envelope check, grammar/`Wire` check, and delivery)
/// into ONE pass over a deferred OK answer (`Unwalked`), returning a borrowed [`TransportBatch`].
pub fn decode_unwalked_batch<'o>(
    unwalked: Unwalked<'o>,
    call: Call<'_>,
    wire: &mut Wire,
) -> Result<TransportBatch<'o>, DecodeUnwalkedErr> {
    let mut bad = None;
    match unwalked.walk(|recs| {
        decode_batch(recs, call, wire).map_err(|e| {
            bad = Some(e);
            e.reason()
        })
    }) {
        Ok(batch) => Ok(batch),
        Err(Refusal::Envelope(reason)) => Err(DecodeUnwalkedErr::Envelope(reason)),
        Err(Refusal::Decode(_)) => Err(DecodeUnwalkedErr::Transport(
            bad.unwrap_or(Bad::Rec(RecErr::Size)),
        )),
    }
}

/// Sink-delivering wrapper over [`decode_unwalked_batch`].
pub fn decode_unwalked(
    unwalked: Unwalked<'_>,
    call: Call<'_>,
    wire: &mut Wire,
    sink: &mut dyn FnMut(TransportOut<'_>),
) -> Result<(), DecodeUnwalkedErr> {
    for item in decode_unwalked_batch(unwalked, call, wire)? {
        sink(item);
    }
    Ok(())
}

/// The whole answer is checked first, then handed to `sink`; a bad answer gives the sink nothing.
/// `wire` is the session's one validator of the output rules (rules L1 to L7 and L9): every record of
/// the answer passes through it, in order, in one single pass. A breach leaves `wire` mid-answer,
/// which is right: a breach ends the session.
pub fn decode(
    recs: Records<'_>,
    call: Call<'_>,
    wire: &mut Wire,
    sink: &mut dyn FnMut(TransportOut<'_>),
) -> Result<(), Bad> {
    for item in decode_batch(recs, call, wire)? {
        sink(item);
    }
    Ok(())
}

/// One pass over an OK answer's records (the leading TOKEN of `begin` is already gone, §10.2). A METRIC
/// record is validated and passed over: `decode_metrics` reads it (§12.17).
fn walk<'o>(
    recs: Records<'o>,
    call: Call<'_>,
    wire: &mut Wire,
    batch: &mut TransportBatch<'o>,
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
            crate::host_side::answer::decode_metric(rec.body)?;
            continue;
        }
        // SDK rc.2: the generic ledger rides any answer; `decode_ledger` reads it (`adapters::record_answer`).
        if matches!(rec.tag, generic::LEDGER | generic::LEDGER_UNREAD) {
            continue;
        }
        if alone || (matches!(call, Call::Begin) && !stated && rec.tag != tag::SESSION) {
            return Err(GRAMMAR);
        }
        wire.record(rec.tag, rec.body).map_err(Bad::Wire)?;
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
                wire.busy();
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
        batch.push(out);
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

/// An EV_RENDEZVOUS argument: one generic TEXT record, the session description.
pub fn encode_rendezvous(w: &mut impl Writer, description: &str) -> Result<(), Full> {
    w.put_text(generic::TEXT, description)
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
