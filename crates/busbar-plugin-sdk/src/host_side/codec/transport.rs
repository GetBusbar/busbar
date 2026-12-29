// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side transport describe decoders, `offer` decoder, event encoders, and session answer codec.

use std::collections::VecDeque;

use crate::fail::FaultReason;
use crate::host_side::answer::{Answer, Refusal, Unwalked};
use crate::records::{Full, Rec, RecErr, Records, U32Rec, Writer, tag as generic};
use crate::slab::ValidatedSlab;
use crate::transport::{
    self as t, CLOSE_ABORT, CLOSE_GRACEFUL, DG_SECURED, E_HEAD, KeyingRec, MSG_BINARY, MSG_FIN,
    MSG_TEXT, PathRec, ROLE_CLIENT, ROLE_SERVER, SH_END_STREAM, tag,
};
use crate::wire::{Breach, Wire};

/// The HTTP status of a traditional HTTP/1.1 `UPGRADE` head (RFC 9110 §15.2.2).
pub const SWITCHING_PROTOCOLS: u32 = 101;
/// The HTTP status of an Extended `CONNECT` / WebTransport `UPGRADE` head (RFC 8441 / RFC 9297).
pub const OK_UPGRADE: u32 = 200;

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

/// Decodes and validates transport describe items (`D_SCHEME`, `D_UPGRADE_WORD`, `D_MESSAGES`,
/// `D_OWNED_HEAD`, `D_IDLE`, `D_FLUSH`, `D_PACED`).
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
    let (mut flush, mut paced, mut answer_slab) = (false, false, false);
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
            tag::D_ANSWER_SLAB => {
                bad(bytes.is_empty() && !answer_slab)?;
                answer_slab = true;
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
        answer_slab,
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

/// Decodes an `offer` answer (`ALPN*` up to `OFFER_MAX`, followed by `PAIR*` defaults for `ROLE_CLIENT` only).
pub fn decode_offer(a: &Answer<'_>, role: u32) -> Result<Offer, RecErr> {
    offer_from(a.records(), role)
}

pub struct Offer {
    pub alpn: Box<[Box<str>]>,
    pub defaults: Box<[(Box<str>, Box<str>)]>,
}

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
                if !is_default_name(name) || value.contains(['\r', '\n', '\0']) {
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

/// URL scheme declared via `D_SCHEME`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredScheme {
    pub scheme: Box<str>,
    pub default_port: u16,
    pub tls: bool,
    pub datagram: bool,
}

/// Transport wire capabilities decoded once at open from describe records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportDeclares {
    pub schemes: Box<[DeclaredScheme]>,
    pub upgrade_words: Box<[Box<str>]>,
    pub messages: bool,
    pub owned_head: Box<[Box<str>]>,
    pub idle: bool,
    pub flush: bool,
    pub paced: bool,
    pub answer_slab: bool,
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
    /// Stream head carried inside a validated core 2.3 `AnswerSlab` (same in-order slot as
    /// `StreamHead`; materialized into records via [`crate::slab::encode_slab_head`] when needed).
    SlabHead {
        stream: u64,
        end_stream: bool,
        slab: crate::slab::ValidatedSlab<'o>,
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
    /// DTLS handshake request pinning `peer_fingerprint` under `alg` (`FP_*`).
    Secure {
        path: u32,
        role: u32,
        alg: u32,
        peer_fingerprint: &'o [u8],
    },
    Rendezvous(&'o str),
    /// Candidate peer `ip:port` checked against egress policy before creating a path.
    PathTarget(&'o str),
    /// Reachability proof on `path` accepted only after core received a datagram from that address.
    PathProven {
        path: u32,
    },
    PathBind {
        path: u32,
        from: Option<u32>,
    },
    /// Input bytes consumed by `ingest` (`0` for `timer`).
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
    /// `input`: maximum byte count the answer's `TAKEN` record may report.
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

    /// `UPGRADE` is valid in response to `emit(E_HEAD)` carrying `H_STATUS(101)` or
    /// `H_STATUS(200)` with `H_METHOD("CONNECT")` (RFC 8441 / RFC 9297).
    fn upgrades(self) -> bool {
        match self {
            Call::Emit { piece, head, .. } => {
                piece & E_HEAD != 0
                    && match head_status(head) {
                        Some(SWITCHING_PROTOCOLS) => true,
                        Some(OK_UPGRADE) => head_is_connect(head),
                        _ => false,
                    }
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

/// Whether `head` carries `H_METHOD` equal to `"CONNECT"` (case-insensitive).
fn head_is_connect(head: &[u8]) -> bool {
    Records::new(head)
        .map_while(Result::ok)
        .find(|rec| rec.tag == generic::H_METHOD)
        .and_then(|rec| rec.text().ok())
        .is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"))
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
            // the stream are in this `Bad` alone, for the caller to report before it takes the reason.
            Bad::Wire(_) => FaultReason::BadRecords(RecErr::Size),
        }
    }
}

/// A grammar breach (count, order, length, flag bit): `RecErr::Size`, as A11's `decode_offer`.
const GRAMMAR: Bad = Bad::Rec(RecErr::Size);

/// Inline capacity of [`TransportBatch`]: up to 8 decoded items sit on the stack with zero heap
/// allocation; longer answers spill into `overflow`.
pub const HELD: usize = 8;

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
        self.peek_at(0)
    }

    /// Borrow the unconsumed item `offset` positions ahead without advancing (`0` = next).
    #[must_use]
    pub fn peek_at(&self, offset: usize) -> Option<&TransportOut<'o>> {
        let inline_rem = self.inline_len.saturating_sub(self.pos);
        if offset < inline_rem {
            self.inline.get(self.pos + offset).and_then(Option::as_ref)
        } else {
            self.overflow.get(offset - inline_rem)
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

impl TransportBatch<'_> {
    pub fn clear(&mut self) {
        for slot in &mut self.inline[..self.inline_len] {
            *slot = None;
        }
        self.inline_len = 0;
        self.overflow.clear();
        self.pos = 0;
    }
}

/// Validates and decodes an OK transport answer in ONE pass into caller-owned `batch`.
/// Whole-or-nothing: on error `batch` is cleared and yields no items.
pub fn decode_batch_into<'o>(
    recs: Records<'o>,
    call: Call<'_>,
    wire: &mut Wire,
    batch: &mut TransportBatch<'o>,
) -> Result<(), Bad> {
    batch.clear();
    if recs.rest().is_empty() && !matches!(call, Call::Begin) && call.input().is_none() {
        return Ok(());
    }
    if let Err(bad) = walk(recs, call, wire, batch) {
        batch.clear();
        return Err(bad);
    }
    Ok(())
}

/// Validates and decodes an OK transport answer in ONE pass into a bounded borrowed [`TransportBatch`].
pub fn decode_batch<'o>(
    recs: Records<'o>,
    call: Call<'_>,
    wire: &mut Wire,
) -> Result<TransportBatch<'o>, Bad> {
    let mut batch = TransportBatch::empty();
    decode_batch_into(recs, call, wire, &mut batch)?;
    Ok(batch)
}

/// Fuses all three transport FFI answer walks into ONE pass over a deferred OK answer (`Unwalked`),
/// writing into caller-owned `batch`.
pub fn decode_unwalked_batch_into<'o>(
    unwalked: Unwalked<'o>,
    call: Call<'_>,
    wire: &mut Wire,
    batch: &mut TransportBatch<'o>,
) -> Result<(), DecodeUnwalkedErr> {
    let decoded = decode_batch_into(unwalked.records(), call, wire, batch);
    judged(&unwalked, decoded).inspect_err(|_| batch.clear())
}

/// The transport decoder's verdict on a deferred answer; the envelope's own refusal, if any, outranks its.
fn judged<T>(unwalked: &Unwalked<'_>, decoded: Result<T, Bad>) -> Result<T, DecodeUnwalkedErr> {
    let bad = decoded.as_ref().err().copied();
    unwalked
        .judged(decoded.map_err(Bad::reason))
        .map_err(|refusal| match refusal {
            Refusal::Envelope(reason) => DecodeUnwalkedErr::Envelope(reason),
            Refusal::Decode(_) => DecodeUnwalkedErr::Transport(bad.unwrap_or(GRAMMAR)),
        })
}

/// One whole message in an `ingest` answer: a sole slab that states `T_TAKEN | T_HEAD | T_BODY |
/// T_STREAM_END`, no part and no `ext_at`. It stands for the four items a [`TransportBatch`] would hold for
/// it: `Taken`, `SlabHead` (its stream still open), `StreamBody` (no `MSG_*` flag) and `StreamEnd`.
#[derive(Clone, Copy, Debug)]
pub struct WholeSlab<'o> {
    pub taken: u32,
    pub stream: u64,
    pub slab: ValidatedSlab<'o>,
    pub body: &'o [u8],
}

/// Decodes a deferred OK answer that is one [`WholeSlab`], without building a batch. The checks are the
/// batch's own in its own order, and `wire` hears of the head only when all of them passed. `None`: another
/// shape, seen from the header alone, with nothing noted; [`decode_unwalked_batch_into`] decodes it.
pub fn decode_unwalked_whole<'o>(
    unwalked: &Unwalked<'o>,
    call: Call<'_>,
    wire: &mut Wire,
) -> Result<Option<WholeSlab<'o>>, DecodeUnwalkedErr> {
    let mut recs = unwalked.records();
    let Some(Ok(rec)) = recs.next() else {
        return Ok(None);
    };
    if rec.tag != generic::ANSWER_SLAB || !states_whole(rec.body) {
        return Ok(None);
    }
    let whole = sole_slab(recs, rec.body, call, wire).and_then(|slab| {
        let hdr = slab.header();
        Ok(WholeSlab {
            taken: slab_taken(call, hdr.taken)?,
            stream: hdr.stream,
            body: slab.bytes_span(hdr.body),
            slab,
        })
    });
    let whole = judged(unwalked, whole)?;
    wire.note_head(whole.stream);
    Ok(Some(whole))
}

/// Whether the header of a slab nobody has validated yet states the shape of a [`WholeSlab`].
fn states_whole(body: &[u8]) -> bool {
    use crate::slab::{AnswerSlab, flags as sf};
    use zerocopy::FromBytes as _;
    const WHOLE: u32 = sf::T_TAKEN | sf::T_HEAD | sf::T_BODY | sf::T_STREAM_END;
    AnswerSlab::read_from_prefix(body).is_ok_and(|(h, _)| {
        h.flags & !(sf::HAS_PATH | sf::BODY_SECRET) == WHOLE && h.n_parts == 0 && h.n_ext == 0
    })
}

/// Checked borrowed view of a sole `TRANSPORT_EMIT` slab with `flags == 0`, `n_ext == 0`, and only
/// wire/opened parts (`WIRE_CONTROL`, `WIRE_PAYLOAD`, `WIRE_END`, `STREAM_OPENED`).
#[derive(Clone, Copy, Debug)]
pub struct EmitSlab<'o> {
    pub slab: ValidatedSlab<'o>,
}

/// Decodes a deferred OK `emit` answer that is one [`EmitSlab`], validating every part against
/// `wire` and the envelope without building a [`TransportBatch`]. `None`: another shape (with
/// `wire` untouched); [`decode_unwalked_batch_into`] decodes it.
pub fn decode_unwalked_emit<'o>(
    unwalked: &Unwalked<'o>,
    call: Call<'_>,
    wire: &mut Wire,
) -> Result<Option<EmitSlab<'o>>, DecodeUnwalkedErr> {
    use crate::slab::{AnswerSlab, op, part_cls};
    use zerocopy::FromBytes as _;
    const EMIT_PARTS: u16 = (1 << part_cls::WIRE_CONTROL)
        | (1 << part_cls::WIRE_PAYLOAD)
        | (1 << part_cls::WIRE_END)
        | (1 << part_cls::STREAM_OPENED);

    let mut recs = unwalked.records();
    let Some(Ok(rec)) = recs.next() else {
        return Ok(None);
    };
    let fast = rec.tag == generic::ANSWER_SLAB
        && AnswerSlab::read_from_prefix(rec.body).is_ok_and(|(h, _)| {
            h.op == op::TRANSPORT_EMIT && h.flags == 0 && h.n_ext == 0 && h.n_parts > 0
        });
    if !fast {
        return Ok(None);
    }
    let slab = judged(unwalked, sole_slab(recs, rec.body, call, wire))?;
    if slab.part_mask() & !EMIT_PARTS != 0 {
        return Ok(None);
    }
    for part in slab.parts() {
        match part.cls {
            part_cls::WIRE_CONTROL | part_cls::WIRE_PAYLOAD => {
                wire.check_part(
                    part.stream,
                    part.cls == part_cls::WIRE_PAYLOAD,
                    slab.bytes_span(part.bytes),
                )
                .map_err(|e| DecodeUnwalkedErr::Transport(Bad::Wire(e)))?;
            }
            part_cls::WIRE_END => {
                wire.check_end(part.stream, part.bytes.off, part.bytes.len)
                    .map_err(|e| DecodeUnwalkedErr::Transport(Bad::Wire(e)))?;
            }
            part_cls::STREAM_OPENED => wire.note_opened(part.stream),
            _ => return Err(DecodeUnwalkedErr::Transport(GRAMMAR)),
        }
    }
    Ok(Some(EmitSlab { slab }))
}

/// Fuses all three transport FFI answer walks into ONE pass over a deferred OK answer (`Unwalked`),
/// returning a borrowed [`TransportBatch`].
pub fn decode_unwalked_batch<'o>(
    unwalked: Unwalked<'o>,
    call: Call<'_>,
    wire: &mut Wire,
) -> Result<TransportBatch<'o>, DecodeUnwalkedErr> {
    let mut batch = TransportBatch::empty();
    decode_unwalked_batch_into(unwalked, call, wire, &mut batch)?;
    Ok(batch)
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

#[derive(Default)]
struct WalkState {
    seen: bool,
    upgraded: bool,
    after_upgrade: bool,
    // `begin` stated `SESSION`; `STREAM_BUSY` must be alone; `ingest`/`timer` require one `TAKEN`.
    stated: bool,
    alone: bool,
    taken: bool,
    // Combined slab + extension disposition (prevents duplicate close, duplicate head, or
    // post-end stream records across primary slab, ordered parts, and `ext_at`).
    slab_mode: bool,
    closed: bool,
    slab_head_stream: Option<u64>,
    ended_inline: Option<u64>,
    ended_spill: Vec<u64>,
}

impl WalkState {
    fn is_ended(&self, stream: u64) -> bool {
        self.ended_inline == Some(stream) || self.ended_spill.contains(&stream)
    }

    fn mark_ended(&mut self, stream: u64) {
        if self.ended_inline.is_none() {
            self.ended_inline = Some(stream);
        } else if !self.is_ended(stream) {
            self.ended_spill.push(stream);
        }
    }
}

fn finish_walk(call: Call<'_>, state: &WalkState) -> Result<(), Bad> {
    if matches!(call, Call::Begin) && !state.stated {
        return Err(GRAMMAR);
    }
    if call.input().is_some() && !state.taken {
        return Err(GRAMMAR);
    }
    Ok(())
}

/// One pass over an OK answer's records (the leading TOKEN of `begin` is already gone, §10.2). A METRIC
/// record is validated and passed over: `decode_metrics` reads it (§12.17).
fn walk<'o>(
    mut recs: Records<'o>,
    call: Call<'_>,
    wire: &mut Wire,
    batch: &mut TransportBatch<'o>,
) -> Result<(), Bad> {
    let mut state = WalkState::default();
    while let Some(rec) = recs.next() {
        let rec = rec?;
        if rec.tag == generic::ANSWER_SLAB {
            if state.seen {
                return Err(GRAMMAR);
            }
            let slab = sole_slab(recs, rec.body, call, wire)?;
            return decode_transport_slab(slab, call, wire, batch);
        }
        walk_record(rec, call, wire, &mut state, batch)?;
    }
    finish_walk(call, &state)
}

/// The slab `body` of an answer to `call`: nothing follows it (`rest`), the session takes slabs, it is valid
/// and it is the operation called for, judged in that order. `wire` is only read.
fn sole_slab<'o>(
    rest: Records<'o>,
    body: &'o [u8],
    call: Call<'_>,
    wire: &Wire,
) -> Result<ValidatedSlab<'o>, Bad> {
    use crate::slab::{op, validate_slab};

    if !rest.rest().is_empty() {
        return Err(GRAMMAR);
    }
    if !wire.allows_answer_slab() {
        return Err(Bad::Tag(generic::ANSWER_SLAB));
    }
    let slab = validate_slab(body).map_err(|e| match e {
        RecErr::Unknown(tag) => Bad::Tag(tag),
        e => Bad::Rec(e),
    })?;
    let op_matches = matches!(
        (call, slab.header().op),
        (Call::Begin, op::TRANSPORT_BEGIN)
            | (Call::Ingest { .. }, op::TRANSPORT_INGEST)
            | (Call::Emit { .. }, op::TRANSPORT_EMIT)
            | (Call::Timer, op::TRANSPORT_TIMER)
            | (Call::Other, op::TRANSPORT_OTHER)
    );
    if !op_matches {
        return Err(GRAMMAR);
    }
    Ok(slab)
}

/// The TAKEN count a slab states: at most the call's input, and none from a call without input.
fn slab_taken(call: Call<'_>, taken: u64) -> Result<u32, Bad> {
    match call.input() {
        Some(input) if taken <= u64::from(input) => Ok(taken as u32),
        _ => Err(GRAMMAR),
    }
}

fn decode_transport_slab<'o>(
    slab: ValidatedSlab<'o>,
    call: Call<'_>,
    wire: &mut Wire,
    batch: &mut TransportBatch<'o>,
) -> Result<(), Bad> {
    use crate::slab::{flags as sf, part_cls};

    let hdr = slab.header();
    let f = hdr.flags;
    let mut state = WalkState {
        slab_mode: true,
        ..WalkState::default()
    };

    if f & sf::T_SESSION != 0 {
        let multiplex = f & sf::T_SESSION_MULTIPLEX != 0;
        let stream_window = hdr.stream as u32;
        let conn_window = (hdr.stream >> 32) as u32;
        state.stated = true;
        state.seen = true;
        batch.push(TransportOut::Session {
            multiplex,
            stream_window,
            conn_window,
        });
    }

    if f & sf::T_STREAM_BUSY != 0 {
        if !call.opens_a_stream() {
            return Err(GRAMMAR);
        }
        wire.busy();
        state.alone = true;
        state.seen = true;
        batch.push(TransportOut::StreamBusy);
        return finish_walk(call, &state);
    }

    if f & sf::T_TAKEN != 0 {
        let taken = slab_taken(call, hdr.taken)?;
        state.taken = true;
        state.seen = true;
        batch.push(TransportOut::Taken(taken));
    }

    if f & sf::T_HEAD != 0 {
        wire.note_head(hdr.stream);
        state.seen = true;
        state.slab_head_stream = Some(hdr.stream);
        if f & sf::T_END_STREAM != 0 {
            state.mark_ended(hdr.stream);
        }
        batch.push(TransportOut::SlabHead {
            stream: hdr.stream,
            end_stream: f & sf::T_END_STREAM != 0,
            slab,
        });
    }

    if f & sf::T_BODY != 0 {
        state.seen = true;
        batch.push(TransportOut::StreamBody {
            stream: hdr.stream,
            flags: 0,
            bytes: slab.bytes_span(hdr.body),
        });
    }

    for part in slab.parts() {
        let out = match part.cls {
            part_cls::WIRE_CONTROL | part_cls::WIRE_PAYLOAD => {
                let payload = part.cls == part_cls::WIRE_PAYLOAD;
                let bytes = slab.bytes_span(part.bytes);
                wire.check_part(part.stream, payload, bytes)
                    .map_err(Bad::Wire)?;
                TransportOut::WirePart {
                    stream: part.stream,
                    payload,
                    bytes,
                }
            }
            part_cls::WIRE_SEALED => {
                wire.check_sealed(part.stream, part.flags, part.bytes.off, part.bytes.len)
                    .map_err(Bad::Wire)?;
                TransportOut::WireSealed {
                    stream: part.stream,
                    slot: part.flags,
                    offset: part.bytes.off,
                    len: part.bytes.len,
                }
            }
            part_cls::WIRE_END => {
                wire.check_end(part.stream, part.bytes.off, part.bytes.len)
                    .map_err(Bad::Wire)?;
                TransportOut::WireEnd {
                    stream: part.stream,
                    how: part.bytes.off,
                    arg: part.bytes.len,
                }
            }
            part_cls::STREAM_BODY => {
                if state.is_ended(part.stream) {
                    return Err(GRAMMAR);
                }
                TransportOut::StreamBody {
                    stream: part.stream,
                    flags: part.flags,
                    bytes: slab.bytes_span(part.bytes),
                }
            }
            part_cls::STREAM_END => {
                if state.is_ended(part.stream) {
                    return Err(GRAMMAR);
                }
                state.mark_ended(part.stream);
                TransportOut::StreamEnd(part.stream)
            }
            part_cls::STREAM_OPENED => {
                wire.note_opened(part.stream);
                TransportOut::StreamOpened(part.stream)
            }
            part_cls::STREAM_RESET => TransportOut::StreamReset {
                stream: part.stream,
                code: part.bytes.off,
                not_processed: part.flags & t::RESET_NOT_PROCESSED != 0,
            },
            part_cls::STREAM_FULL => TransportOut::StreamFull(part.stream),
            part_cls::STREAM_WRITABLE => TransportOut::StreamWritable(part.stream),
            _ => return Err(GRAMMAR),
        };
        state.seen = true;
        batch.push(out);
    }

    if f & sf::T_STREAM_END != 0 {
        if state.is_ended(hdr.stream) {
            return Err(GRAMMAR);
        }
        state.seen = true;
        state.mark_ended(hdr.stream);
        batch.push(TransportOut::StreamEnd(hdr.stream));
    }

    if f & sf::T_NO_NEW_STREAMS != 0 {
        state.seen = true;
        batch.push(TransportOut::NoNewStreams);
    }
    if f & sf::HAS_WAKE_AT != 0 {
        state.seen = true;
        batch.push(TransportOut::WakeAt(hdr.wake_at));
    }
    if f & (sf::T_CLOSE_GRACEFUL | sf::T_CLOSE_ABORT) != 0 {
        state.seen = true;
        state.closed = true;
        batch.push(TransportOut::Close {
            abort: f & sf::T_CLOSE_ABORT != 0,
        });
    }

    // Reject nested slabs and observation records (`METRIC`/`LEDGER`) inside transport `ext_at`
    // because the loader records observations only from top-level answer records.
    for rec in slab.ext_records() {
        let rec = rec?;
        if matches!(
            rec.tag,
            generic::ANSWER_SLAB | generic::METRIC | generic::LEDGER | generic::LEDGER_UNREAD
        ) {
            return Err(Bad::Tag(rec.tag));
        }
        walk_record(rec, call, wire, &mut state, batch)?;
    }

    finish_walk(call, &state)
}

fn walk_record<'o>(
    rec: Rec<'o>,
    call: Call<'_>,
    wire: &mut Wire,
    state: &mut WalkState,
    batch: &mut TransportBatch<'o>,
) -> Result<(), Bad> {
    if rec.tag == generic::METRIC {
        crate::host_side::answer::decode_metric(rec.body)?;
        return Ok(());
    }
    if matches!(rec.tag, generic::LEDGER | generic::LEDGER_UNREAD) {
        return Ok(());
    }
    if state.alone || (matches!(call, Call::Begin) && !state.stated && rec.tag != tag::SESSION) {
        return Err(GRAMMAR);
    }
    wire.record(rec.tag, rec.body).map_err(Bad::Wire)?;
    let leftover_ok = core::mem::replace(&mut state.after_upgrade, false);
    // After UPGRADE the answer holds at most its one LEFTOVER (§12.27 step 3: the framer writes nothing).
    if state.upgraded && !(leftover_ok && rec.tag == tag::LEFTOVER) {
        return Err(GRAMMAR);
    }
    let out = match rec.tag {
        // The one set of output rules. The record was judged by the session's validator just above
        // (`wire.record`, rules L1 to L7 and L9); here it is only read for the engine's writer.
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
            if !matches!(call, Call::Begin) || state.seen {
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
            state.stated = true;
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
            if state.seen || !call.opens_a_stream() {
                return Err(GRAMMAR);
            }
            state.alone = true;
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
            if state.closed {
                return Err(GRAMMAR);
            }
            let c = rec.pod::<t::CloseRec>()?;
            reserved(c._r)?;
            state.closed = true;
            match c.how {
                CLOSE_GRACEFUL => TransportOut::Close { abort: false },
                CLOSE_ABORT => TransportOut::Close { abort: true },
                _ => return Err(GRAMMAR),
            }
        }
        tag::WAKE_AT => TransportOut::WakeAt(rec.pod::<t::WakeAt>()?.mono_ns),
        tag::UPGRADE => {
            if state.seen || !call.upgrades() {
                return Err(GRAMMAR);
            }
            state.upgraded = true;
            state.after_upgrade = true;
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
            if state.slab_head_stream == Some(h.stream) || state.is_ended(h.stream) {
                return Err(GRAMMAR);
            }
            if state.slab_mode && h.flags & SH_END_STREAM != 0 {
                state.mark_ended(h.stream);
            }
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
            if state.is_ended(b.stream) {
                return Err(GRAMMAR);
            }
            TransportOut::StreamBody {
                stream: b.stream,
                flags: b.flags,
                bytes: tail,
            }
        }
        tag::STREAM_END => {
            let id = stream(&rec)?;
            if state.is_ended(id) {
                return Err(GRAMMAR);
            }
            if state.slab_mode {
                state.mark_ended(id);
            }
            TransportOut::StreamEnd(id)
        }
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
            if state.is_ended(f.stream) {
                return Err(GRAMMAR);
            }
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
        // Bytes of input consumed; required once on `ingest`/`timer` and bounded by `input`.
        tag::TAKEN => {
            let n = rec.pod::<U32Rec>()?;
            reserved(n._r)?;
            match call.input() {
                Some(input) if !state.taken && n.value <= input => {}
                _ => return Err(GRAMMAR),
            }
            state.taken = true;
            TransportOut::Taken(n.value)
        }
        other => return Err(Bad::Tag(other)),
    };
    state.seen = true;
    batch.push(out);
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
    w.put_parts_secret(generic::TEXT, &[description.as_bytes()])
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
