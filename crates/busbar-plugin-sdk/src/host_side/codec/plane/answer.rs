// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Single-pass plane answer validator and decoder into [`PlaneOut`].

use super::describe::run_lifetime_ok;
use super::out::{FactRef, PlaneOut};
use super::retired_attempt as rt;
use super::usage::Declaration;
use super::walk::{
    Nested, TrustRead, check, class_text, commit_ops, demux_rules, digest, held_push, order,
    read_channel, read_issue, read_trust, split, utf8,
};
use super::wants::{ACCEPT_NEEDS_MAX, STICKY_KEY_MAX, is_want};
use super::{core_carrier, decode_run_usage};
use crate::fail::FaultReason;
use crate::host_side::answer::{MetricObsIn, top_level};
use crate::plane::{self as p, tag as t};
use crate::records::{FactRec, FactTextRec, Rec, RecErr, Records, U32Rec, tag as g};

/// The bits a MSG / UP_MSG flags word may state; an EX_MSG may also state MSG_ASK, MSG_FLUSH or MSG_PACED.
pub const MSG_BITS: u32 = p::MSG_TEXT | p::MSG_BINARY | p::MSG_FIN;

/// Host observer hooks invoked during a plane answer walk (counters/diagnostics only, never verdicts).
pub trait Notes {
    fn walked(&mut self);
    fn over_cap(
        &mut self,
        declaration: Declaration<'_>,
        part: &'static str,
        rec: &Rec<'_>,
        over: bool,
    );
}

/// The [`Notes`] of a host that counts nothing: the engine's walks, tests and offline validation.
pub struct Silent;

impl Notes for Silent {
    fn walked(&mut self) {}
    fn over_cap(&mut self, _: Declaration<'_>, _: &'static str, _: &Rec<'_>, _: bool) {}
}

/// Plane method whose answer is being validated (`Piece` carries its `from` direction).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Request,
    Upstream,
    Channel,
    Piece(u32),
    End,
    Rewrite,
    Render,
    Probe,
    Demux,
    /// `admin(ADMIN_TICK)`: permits `PUSH*` and `EMIT*` only.
    Tick,
}

/// Cross-record state accumulated during a plane answer walk.
#[derive(Default)]
pub struct Seen {
    pub forward: bool,
    pub accepted: bool,
    pub accepted_twice: bool,
    pub accept_stated: bool,
    pub accept_keys: u32,
    pub accept_needs: usize,
    pub intent: bool,
    pub client: bool,
    /// `ATTEMPT` with `RETRY`, `HARD`, or `DECLINE`: disallows to-client records (and upstream records on `DECLINE`).
    pub no_client: bool,
    pub decline: bool,
    pub up: bool,
    pub head: bool,
    pub trailers: bool,
    /// Render state: 0 = before `RESPOND`, 1 = head, 2 = after `BODY`, 3 = trailers, 4 = after `END`.
    pub render: u8,
    pub demux: bool,
    pub resource_echo: bool,
    pub open_body: bool,
    pub up_exchange: u32,
    pub output: bool,
    pub unread: bool,
    pub usage_unread: bool,
    pub run_usage: bool,
    pub channel: bool,
    pub protocol_slot: bool,
    pub origin_slot: bool,
    pub provider: bool,
    pub provider_unknown: bool,
    pub member_refusal: bool,
    pub member_refusal_unknown: bool,
    pub ask_pending: bool,
    pub ask_pending_set: bool,
    pub ask_pending_unknown: bool,
    pub fc_challenge_unknown: bool,
    pub raised: bool,
    pub continues_walk: bool,
    pub document: bool,
    pub fields: u64,
    pub projected: u32,
    pub held_push: bool,
    pub work_opens: u8,
    pub up_body: bool,
    pub up_msg: bool,
    pub up_body_unchanged: bool,
    pub cl_body: bool,
    pub cl_body_unchanged: bool,
    pub piece_has_body: bool,
    pub finish_closed: bool,
    pub needs_session: bool,
    pub detach: bool,
    /// A `request` answer may state its upstream exchange inline ([`Declaration::single_ask`]).
    pub inline_ok: bool,
}

/// Maximum `D_PROJECT_KEY` declarations per plane (bitmask width of [`Seen::fields`]).
pub const MAX_PROJECT_KEYS: usize = 64;
const _: () = assert!(MAX_PROJECT_KEYS <= u64::BITS as usize);

/// Projection fact IDs allowed at most once each in a `request` answer.
pub const PROJECTION_FACTS: core::ops::RangeInclusive<u32> =
    crate::fail::fact::PJ_MEMBER..=crate::fail::fact::PJ_TEXT_COMPLETE;
const _: () = assert!(crate::fail::fact::PJ_TEXT_COMPLETE - crate::fail::fact::PJ_MEMBER < 32);

/// Enforces per-answer projection caps (one `CONVERSATION` or `CONTENT <= 4 MiB`, unique projection facts).
pub fn projection_caps(
    call: Call,
    declaration: Declaration<'_>,
    s: &mut Seen,
    rec: &Rec<'_>,
    notes: &mut dyn Notes,
) -> Result<(), FaultReason> {
    let (part, over, again) = match rec.tag {
        g::CONVERSATION => (
            "conversation",
            false,
            core::mem::replace(&mut s.document, true),
        ),
        t::CONTENT => (
            "content",
            rec.body.len() > MAX_CONTENT,
            core::mem::replace(&mut s.document, true),
        ),
        g::FACT | g::FACT_TEXT => {
            let key = fact_key(rec).map_err(fault)?;
            if call != Call::Request || !PROJECTION_FACTS.contains(&key) {
                return Ok(());
            }
            let bit = 1u32 << (key - PROJECTION_FACTS.start());
            let again = s.projected & bit != 0;
            s.projected |= bit;
            ("facts", false, again)
        }
        _ => return Ok(()),
    };
    if !over && !again {
        return Ok(());
    }
    Err(over_cap(declaration, part, rec, over, notes))
}

/// A record past a projection cap: the host is told (`Notes::over_cap`), and may count it and WARN
/// with the instance, the tag and its size, never a byte of it. [`Silent`] does neither. The answer is
/// a plane fault, handed to nobody.
#[cold]
#[inline(never)]
pub fn over_cap(
    declaration: Declaration<'_>,
    part: &'static str,
    rec: &Rec<'_>,
    over: bool,
    notes: &mut dyn Notes,
) -> FaultReason {
    notes.over_cap(declaration, part, rec, over);
    if over {
        FaultReason::BadRecords(RecErr::Size)
    } else {
        misplaced(rec.tag)
    }
}

/// A misplaced record: FAULT BadRecords naming the tag.
pub fn misplaced(tag: u16) -> FaultReason {
    FaultReason::BadRecords(RecErr::Unknown(tag))
}

/// A malformed record: an unknown tag is FAULT UnknownTag, anything else FAULT BadRecords.
pub fn fault(e: RecErr) -> FaultReason {
    match e {
        RecErr::Unknown(tag) => FaultReason::UnknownTag(tag),
        e => FaultReason::BadRecords(e),
    }
}

/// Error returned by [`decode_deferred_answer`], preserving envelope-vs-plane fault precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaneDeferredErr {
    Status(crate::types::Status),
    Envelope(FaultReason),
    Plane(FaultReason),
}

/// Decodes a [`crate::host_side::answer::DeferredAnswer`] in a single pass, staging all items
/// before delivering any to `sink`. Envelope faults outrank kind-decoder faults.
pub fn decode_deferred_answer(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    answer: crate::host_side::answer::DeferredAnswer<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    notes: &mut dyn Notes,
) -> Result<(), PlaneDeferredErr> {
    match answer {
        crate::host_side::answer::DeferredAnswer::Walked(ans) => {
            if ans.status != crate::types::Status::OK {
                return Err(PlaneDeferredErr::Status(ans.status));
            }
            decode_answer(call, demux, declaration, ans.records(), sink, notes)
                .map_err(PlaneDeferredErr::Plane)
        }
        crate::host_side::answer::DeferredAnswer::Unwalked(unwalked) => unwalked
            .walk(|recs| decode_answer(call, demux, declaration, recs, sink, notes))
            .map_err(|r| match r {
                crate::host_side::answer::Refusal::Envelope(e) => PlaneDeferredErr::Envelope(e),
                crate::host_side::answer::Refusal::Decode(d) => PlaneDeferredErr::Plane(d),
            }),
    }
}

/// Decodes one OK answer of `call` into the sink. `demux` = the image declared `demux` (a CHANNEL is otherwise
/// FAULT UnknownTag). The answer is checked whole before the first item reaches the sink.
pub fn decode_answer(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    notes: &mut dyn Notes,
) -> Result<(), FaultReason> {
    decode_recording(call, demux, declaration, recs, sink, &mut |_| {}, notes)
}

/// One item of an answer's walk, in answer order: one for the sink, or a METRIC observation for the recorder.
pub enum Held<'o> {
    Out(PlaneOut<'o>),
    Metric(MetricObsIn<'o>),
}

/// Stack buffer capacity for single-walk whole-or-nothing delivery before falling back to a second pass.
pub const HELD: usize = 32;

macro_rules! sdk_one { ($($i:item)*) => { $($i)* }; }

sdk_one! {
    /// Compact hot-path staged item (`32 B`, where an `Option<Held>` takes over `100 B`) for single-pass delivery.
    /// Cold variants (`Channel`, `Metric`, `Trust`, `Sight`, `Store`, etc.) fall back to the second walk.
    enum FastHeld<'o> { Empty, Respond(u16), Header(&'o str, u32, u32), Body(u32, u32), BodyUnchanged, End, Trailers, Forward(bool), WantU(u32, u64), WantText(u32, &'o str), UpCarrier(u32, u32), UpMethod(&'o str), UpPath(&'o str), UpOriginPath, UpScope(&'o str), UpBody(u32, u32), UpBodyUnchanged, UpEnd, UpCut, UpOpen, UpNew(u32, u32, u32), FactU(u32, u64), FactText(u32, &'o str), Ledger(&'o str, u64), LedgerUnread(u8), Finish, FinishClosed }
    #[inline] fn span_in(base: &[u8], slice: &[u8]) -> Option<(u32, u32)> { if slice.is_empty() { return Some((0, 0)); } let off = slice.as_ptr().addr().checked_sub(base.as_ptr().addr())?; let end = off.checked_add(slice.len())?; if end > base.len() { return None; } Some((u32::try_from(off).ok()?, u32::try_from(slice.len()).ok()?)) }
    #[inline] fn slice_of(base: &[u8], off: u32, len: u32) -> &[u8] { if len == 0 { return &[]; } let start = off as usize; &base[start..start + len as usize] }
    impl<'o> FastHeld<'o> {
        #[inline] fn from_held(base: &[u8], item: Held<'o>) -> Option<Self> { let Held::Out(out) = item else { return None; }; Some(match out { PlaneOut::Respond { status } => Self::Respond(status), PlaneOut::Header(name, val) => { let (o, l) = span_in(base, val)?; Self::Header(name, o, l) } PlaneOut::Body(b) => { let (o, l) = span_in(base, b)?; Self::Body(o, l) } PlaneOut::BodyUnchanged => Self::BodyUnchanged, PlaneOut::End => Self::End, PlaneOut::Trailers => Self::Trailers, PlaneOut::Forward { stream } => Self::Forward(stream), PlaneOut::Want(k, FactRef::U(v)) => Self::WantU(k, v), PlaneOut::Want(k, FactRef::Text(v)) => Self::WantText(k, v), PlaneOut::UpCarrier { carrier, outbound } => Self::UpCarrier(carrier, outbound), PlaneOut::UpMethod(m) => Self::UpMethod(m), PlaneOut::UpPath(p) => Self::UpPath(p), PlaneOut::UpOriginPath => Self::UpOriginPath, PlaneOut::UpScope(s) => Self::UpScope(s), PlaneOut::UpBody(b) => { let (o, l) = span_in(base, b)?; Self::UpBody(o, l) } PlaneOut::UpBodyUnchanged => Self::UpBodyUnchanged, PlaneOut::UpEnd => Self::UpEnd, PlaneOut::UpCut => Self::UpCut, PlaneOut::UpOpen => Self::UpOpen, PlaneOut::UpNew { exchange, carrier, outbound } => Self::UpNew(exchange, carrier, outbound), PlaneOut::Fact(k, FactRef::U(v)) => Self::FactU(k, v), PlaneOut::Fact(k, FactRef::Text(v)) => Self::FactText(k, v), PlaneOut::Ledger { thing, total_micros } => Self::Ledger(thing, total_micros), PlaneOut::LedgerUnread { reason } => Self::LedgerUnread(reason), PlaneOut::Finish => Self::Finish, PlaneOut::FinishClosed => Self::FinishClosed, _ => return None }) }
        #[inline] fn into_plane_out(self, base: &'o [u8]) -> Option<PlaneOut<'o>> { Some(match self { Self::Empty => return None, Self::Respond(status) => PlaneOut::Respond { status }, Self::Header(name, o, l) => PlaneOut::Header(name, slice_of(base, o, l)), Self::Body(o, l) => PlaneOut::Body(slice_of(base, o, l)), Self::BodyUnchanged => PlaneOut::BodyUnchanged, Self::End => PlaneOut::End, Self::Trailers => PlaneOut::Trailers, Self::Forward(stream) => PlaneOut::Forward { stream }, Self::WantU(k, v) => PlaneOut::Want(k, FactRef::U(v)), Self::WantText(k, v) => PlaneOut::Want(k, FactRef::Text(v)), Self::UpCarrier(carrier, outbound) => PlaneOut::UpCarrier { carrier, outbound }, Self::UpMethod(m) => PlaneOut::UpMethod(m), Self::UpPath(p) => PlaneOut::UpPath(p), Self::UpOriginPath => PlaneOut::UpOriginPath, Self::UpScope(s) => PlaneOut::UpScope(s), Self::UpBody(o, l) => PlaneOut::UpBody(slice_of(base, o, l)), Self::UpBodyUnchanged => PlaneOut::UpBodyUnchanged, Self::UpEnd => PlaneOut::UpEnd, Self::UpCut => PlaneOut::UpCut, Self::UpOpen => PlaneOut::UpOpen, Self::UpNew(exchange, carrier, outbound) => PlaneOut::UpNew { exchange, carrier, outbound }, Self::FactU(k, v) => PlaneOut::Fact(k, FactRef::U(v)), Self::FactText(k, v) => PlaneOut::Fact(k, FactRef::Text(v)), Self::Ledger(thing, total_micros) => PlaneOut::Ledger { thing, total_micros }, Self::LedgerUnread(reason) => PlaneOut::LedgerUnread { reason }, Self::Finish => PlaneOut::Finish, Self::FinishClosed => PlaneOut::FinishClosed }) }
    }
    /// Validates the entire answer before delivering any item to `sink` or `record` (single pass up to [`HELD`]).
    pub fn decode_recording<'o>(
        call: Call,
        demux: bool,
        declaration: Declaration<'o>,
        recs: Records<'o>,
        sink: &mut dyn FnMut(PlaneOut<'o>),
        record: &mut dyn FnMut(MetricObsIn<'o>),
        notes: &mut dyn Notes,
    ) -> Result<(), FaultReason> {
        let mut probe = recs;
        if let Some(Ok(first)) = probe.next()
            && first.tag == g::ANSWER_SLAB
        {
            if probe.next().is_some() {
                return Err(misplaced(g::ANSWER_SLAB));
            }
            let cx = SlabCtx {
                call,
                demux,
                declaration,
            };
            return decode_plane_slab(cx, first.body, sink, record, notes);
        }
        let base = recs.rest();
        let mut held: [FastHeld<'_>; HELD] = [const { FastHeld::Empty }; HELD];
        let (mut items, mut spilled) = (0usize, false);
        notes.walked();
        walk(call, demux, declaration, recs, notes, &mut |item| {
            if !spilled {
                if let Some(slot) = held.get_mut(items) {
                    if let Some(fast) = FastHeld::from_held(base, item) {
                        *slot = fast;
                    } else {
                        spilled = true;
                    }
                } else {
                    spilled = true;
                }
            }
            items += 1;
        })?;
        if !spilled {
            for slot in &mut held[..items] {
                if let Some(out) = core::mem::replace(slot, FastHeld::Empty).into_plane_out(base) {
                    sink(out);
                }
            }
            return Ok(());
        }
        let mut hand = |item: Held<'o>| match item {
            Held::Out(out) => sink(out),
            Held::Metric(observation) => record(observation),
        };
        notes.walked();
        walk(call, demux, declaration, recs, notes, &mut hand)
    }
}

struct SlabCtx<'o> {
    call: Call,
    demux: bool,
    declaration: Declaration<'o>,
}

fn expected_slab_op(call: Call) -> Option<u16> {
    use crate::slab::op;
    Some(match call {
        Call::Request => op::PLANE_REQUEST,
        Call::Upstream => op::PLANE_UPSTREAM,
        Call::Piece(p::FROM_CLIENT) => op::PLANE_PIECE_CLIENT,
        Call::Piece(p::FROM_UPSTREAM) => op::PLANE_PIECE_UPSTREAM,
        Call::Piece(p::FROM_CORE) => op::PLANE_PIECE_CORE,
        Call::End => op::PLANE_END,
        Call::Render => op::PLANE_RENDER,
        Call::Probe => op::PLANE_PROBE,
        Call::Piece(_) | Call::Channel | Call::Rewrite | Call::Demux | Call::Tick => return None,
    })
}

fn init_seen(call: Call, declaration: Declaration<'_>) -> Seen {
    Seen {
        head: matches!(call, Call::Upstream | Call::Probe),
        inline_ok: declaration.single_ask(),
        piece_has_body: declaration.piece_flags() & p::P_BODY != 0,
        provider_unknown: declaration.additions().revision() < p::W_PROVIDER_SINCE,
        member_refusal_unknown: declaration.additions().revision() < p::F_MEMBER_REFUSAL_SINCE,
        ask_pending_unknown: declaration.additions().revision() < p::F_ASK_PENDING_SINCE,
        fc_challenge_unknown: declaration.additions().revision() < p::FC_CHALLENGE_SINCE,
        ..Seen::default()
    }
}

fn walk_one_record<'o>(
    call: Call,
    demux: bool,
    declaration: Declaration<'o>,
    s: &mut Seen,
    rec: &Rec<'o>,
    notes: &mut dyn Notes,
    sink: &mut dyn FnMut(Held<'o>),
) -> Result<(), FaultReason> {
    top_level(rec.tag)?;
    if bitset_has(&ADDED_BITS, rec.tag) && !declaration.additions().knows(rec.tag) {
        return Err(FaultReason::UnknownTag(rec.tag));
    }
    if rec.tag == g::METRIC && call != Call::Channel {
        let observation =
            crate::host_side::answer::decode_metric(rec.body).map_err(FaultReason::BadRecords)?;
        sink(Held::Metric(observation));
        return Ok(());
    }
    if rec.tag == t::CHANNEL && !demux {
        return Err(FaultReason::UnknownTag(t::CHANNEL));
    }
    if bitset_has(&RETIRED_BITS, rec.tag) {
        return Err(misplaced(rec.tag));
    }
    place(call, s, rec)?;
    if matches!(
        rec.tag,
        g::CONVERSATION | t::CONTENT | g::FACT | g::FACT_TEXT
    ) {
        projection_caps(call, declaration, s, rec, notes)?;
    }
    let out = match rec.tag {
        t::PROJECT_FIELD => project_field(rec, declaration, s, notes)?,
        t::CONTENT => content(rec, declaration).map_err(fault)?,
        t::OUTPUT => output(rec, declaration).map_err(fault)?,
        t::OUTPUT_UNREAD => output_unread(rec, declaration).map_err(fault)?,
        g::FACT | g::FACT_TEXT if fact_key(rec).map_err(fault)? == p::W_NEEDS => {
            need(rec, declaration).map_err(fault)?
        }
        _ => item(rec).map_err(fault)?,
    };
    if call == Call::Channel
        && matches!(&out, PlaneOut::Channel { carrier, .. } if *carrier != p::CARRIER_STDIO)
    {
        return Err(misplaced(rec.tag));
    }
    // Every SIGHT flag bit arrived in one revision.
    let since = match &out {
        PlaneOut::Channel { flags, .. } if flags & p::CH_WATCH != 0 => p::CH_WATCH_SINCE,
        PlaneOut::Sight { flags, .. } if *flags != 0 => p::SIGHT_STALE_SINCE,
        _ => 0,
    };
    if declaration.additions().revision() < since {
        return Err(misplaced(rec.tag));
    }
    sink(Held::Out(out));
    Ok(())
}

fn finish_seen(call: Call, s: &Seen) -> Result<(), FaultReason> {
    if s.raised && !s.continues_walk {
        return Err(misplaced(g::FACT_TEXT));
    }
    // `FORWARD` permits at most one `WORK_OPEN` and no other intent or client records alongside it.
    let opens_beside = s.work_opens > 1;
    let late = s.forward && (s.intent || s.client || opens_beside);
    if late || (s.no_client && s.client) || (s.decline && s.up) {
        return Err(misplaced(if late { t::FORWARD } else { t::ATTEMPT }));
    }
    if s.finish_closed
        && (s.forward
            || s.intent
            || s.up
            || s.detach
            || s.continues_walk
            || s.decline
            || s.work_opens > 0
            || s.needs_session)
    {
        return Err(misplaced(t::FINISH_CLOSED));
    }
    if s.trailers && s.render != 4 {
        return Err(misplaced(t::TRAILERS));
    }
    if s.output && !s.client {
        return Err(misplaced(t::OUTPUT));
    }
    if s.unread && !s.client {
        return Err(misplaced(t::OUTPUT_UNREAD));
    }
    if s.ask_pending && !s.client {
        return Err(misplaced(g::FACT));
    }
    if call == Call::Render && s.render != 4 {
        return Err(misplaced(t::END));
    }
    if call == Call::Channel && !s.channel {
        return Err(misplaced(t::CHANNEL));
    }
    Ok(())
}

fn decode_plane_slab<'o>(
    cx: SlabCtx<'o>,
    body: &'o [u8],
    sink: &mut dyn FnMut(PlaneOut<'o>),
    record: &mut dyn FnMut(MetricObsIn<'o>),
    notes: &mut dyn Notes,
) -> Result<(), FaultReason> {
    use crate::slab::{
        Span, fact_kind, flags as sf, known_header, method, pair_flags, part_cls, validate_slab,
    };

    if !cx.declaration.answer_slab() || !cx.declaration.additions().knows(t::D_ANSWER_SLAB) {
        return Err(FaultReason::UnknownTag(g::ANSWER_SLAB));
    }
    notes.walked();
    let slab = validate_slab(body).map_err(fault)?;
    let hdr = slab.header();
    let Some(want_op) = expected_slab_op(cx.call) else {
        return Err(misplaced(g::ANSWER_SLAB));
    };
    if hdr.op != want_op {
        return Err(misplaced(g::ANSWER_SLAB));
    }

    let f = hdr.flags;
    let mut s = init_seen(cx.call, cx.declaration);
    let flow = matches!(cx.call, Call::Request | Call::Piece(_));
    let upstream = matches!(cx.call, Call::Upstream | Call::Probe);

    // Phase 1: seed `Seen` from slab header, facts, parts, pairs, and validate `ext_at`
    // before delivering any item to `sink` or `record`.
    if f & sf::FORWARD != 0 {
        if !matches!(cx.call, Call::Request | Call::Piece(p::FROM_CORE)) {
            return Err(misplaced(t::FORWARD));
        }
        s.forward = true;
        if cx.call == Call::Request && s.inline_ok {
            s.head = true;
        }
    }
    let inline = cx.call == Call::Request && s.forward && s.inline_ok;
    const ADDED_FLAGS: u32 =
        sf::UP_ORIGIN_PATH | sf::UP_BODY_UNCHANGED | sf::CL_BODY_UNCHANGED | sf::FINISH_CLOSED;
    let (allowed, known) = plane_flag_masks(cx.call, cx.declaration, &s, (upstream, inline, flow));
    if (f & !allowed) != 0
        || ((f & ADDED_FLAGS) & !known) != 0
        || (!s.head && hdr.method_id != method::NONE)
    {
        return Err(first_flag_fault(f, allowed, known, hdr.method_id, s.head));
    }
    seed_seen_flags(cx.call, f, hdr.method_id, &mut s);

    let fflags = slab.fact_flags();
    if fflags & 2 != 0 || (fflags & 1 != 0 && !s.forward) {
        for fl in slab.facts() {
            let is_text = fl.kind == fact_kind::TEXT;
            let text = is_text.then(|| slab.str_span(Span::unpack_u64(fl.value)));
            if cx.call == Call::Request && PROJECTION_FACTS.contains(&fl.key) {
                let bit = 1u32 << (fl.key - PROJECTION_FACTS.start());
                if s.projected & bit != 0 {
                    let synth = Rec {
                        tag: if is_text { g::FACT_TEXT } else { g::FACT },
                        body: text.map_or(&[], str::as_bytes),
                    };
                    return Err(over_cap(cx.declaration, "facts", &synth, false, notes));
                }
                s.projected |= bit;
            }
            if fl.key == p::W_PROVIDER
                && (s.provider_unknown || !is_text || core::mem::replace(&mut s.provider, true))
            {
                return Err(misplaced(g::FACT_TEXT));
            }
            if fl.key == p::F_MEMBER_REFUSAL {
                let ok = !s.member_refusal_unknown
                    && text.is_some_and(|t| !t.is_empty() && t.len() <= p::MEMBER_REFUSAL_MAX)
                    && cx.call == Call::Piece(p::FROM_UPSTREAM)
                    && !core::mem::replace(&mut s.member_refusal, true);
                if !ok {
                    return Err(misplaced(g::FACT_TEXT));
                }
            }
            if fl.key == p::F_ASK_PENDING {
                let ok = !s.ask_pending_unknown
                    && !is_text
                    && fl.value <= 1
                    && matches!(cx.call, Call::Piece(p::FROM_UPSTREAM | p::FROM_CORE))
                    && !core::mem::replace(&mut s.ask_pending, true);
                if !ok {
                    return Err(misplaced(g::FACT));
                }
                s.ask_pending_set = fl.value == 1;
            }
            if is_want(fl.key) {
                if !s.forward {
                    if fl.key != p::W_NEEDS || cx.call != Call::Piece(p::FROM_UPSTREAM) {
                        return Err(misplaced(if is_text { g::FACT_TEXT } else { g::FACT }));
                    }
                    s.raised = true;
                }
                if fl.key == p::W_NEEDS {
                    let Some(text) = text else {
                        return Err(fault(RecErr::Size));
                    };
                    validate_need_text(text, cx.declaration).map_err(fault)?;
                }
            }
        }
    }

    let pmask = slab.part_mask();
    if pmask != 0 {
        let allowed_mask = (1u16 << part_cls::PLANE_MSG) | (1u16 << part_cls::PLANE_UP_MSG);
        if pmask & !allowed_mask != 0 {
            return Err(misplaced(g::ANSWER_SLAB));
        }
        if pmask & (1u16 << part_cls::PLANE_MSG) != 0 {
            s.client = true;
        }
        if pmask & (1u16 << part_cls::PLANE_UP_MSG) != 0 {
            if cx.call == Call::Request && !inline {
                return Err(misplaced(t::UP_MSG));
            }
            s.up = true;
            s.up_msg = true;
        }
    }

    if slab.has_upstream_pair() {
        // A piece opens an exchange only by an ext UP_NEW, so its header pairs have no upstream to go to.
        if flow && !inline {
            return Err(misplaced(g::PAIR));
        }
        s.up = true;
    }
    if slab.has_non_upstream_pair() {
        if upstream {
            s.up = true;
        } else {
            s.client = true;
        }
    }

    // Validate `ext_at` records against the slab-seeded `Seen` (forbidding slab-header duplicates
    // and any extension message/trailer/head record that would replay after a primary terminal).
    let ext_recs = slab.ext_records();
    let cl_ended = f & (sf::END | sf::FINISH | sf::FINISH_CLOSED) != 0;
    let cl_trailers_or_ended = cl_ended || f & sf::TRAILERS != 0;
    let up_ended = f & (sf::UP_END | sf::UP_CUT | sf::FINISH | sf::FINISH_CLOSED) != 0;
    let finished = f & (sf::FINISH | sf::FINISH_CLOSED) != 0;
    for rec in ext_recs {
        let rec = rec.map_err(fault)?;
        if matches!(
            rec.tag,
            t::FINISH_CLOSED | t::FORWARD | g::H_METHOD | g::ANSWER_SLAB
        ) {
            return Err(misplaced(rec.tag));
        }
        if cl_trailers_or_ended
            && matches!(
                rec.tag,
                t::RESPOND | t::BODY | t::CL_BODY_UNCHANGED | t::MSG | t::TRAILERS
            )
        {
            return Err(misplaced(rec.tag));
        }
        // Behind an ext UP_NEW a PAIR is the new exchange's, not the ended client answer's.
        if cl_ended && (rec.tag == t::END || (rec.tag == g::PAIR && s.up_exchange == 0)) {
            return Err(misplaced(rec.tag));
        }
        // A PAIR is the upstream's here; in a piece's answer it is the client's, which may outlive the upstream.
        if up_ended
            && s.up_exchange == 0
            && ((rec.tag == g::PAIR && (upstream || inline))
                || matches!(
                    rec.tag,
                    t::UP_CARRIER
                        | t::T_PROTOCOL
                        | t::UP_BODY
                        | t::UP_BODY_UNCHANGED
                        | t::UP_OPEN
                        | t::UP_MSG
                        | t::UP_SCOPE
                        | g::H_PATH
                        | t::UP_END
                        | t::UP_CUT
                ))
        {
            return Err(misplaced(rec.tag));
        }
        if finished && rec.tag == t::FINISH {
            return Err(misplaced(rec.tag));
        }
        walk_one_record(
            cx.call,
            cx.demux,
            cx.declaration,
            &mut s,
            &rec,
            notes,
            &mut |_| {},
        )?;
    }

    finish_seen(cx.call, &s)?;

    // Phase 2: whole answer validated; deliver items in canonical order.
    // A known id goes along only where the host asks for it and validation matched it to the name: `NONE` may stand
    // beside any name, so it is never handed over as an answer.
    let known = cx.declaration.known_headers();
    let header = |name: &'o str, value: &'o [u8], id: u16| {
        if known && id != known_header::NONE {
            PlaneOut::KnownHeader(id, name, value)
        } else {
            PlaneOut::Header(name, value)
        }
    };
    if f & sf::FORWARD != 0 {
        sink(PlaneOut::Forward {
            stream: f & sf::FWD_STREAM != 0,
        });
    }
    if let Some(m) = slab.method_str() {
        sink(PlaneOut::UpMethod(m));
    }
    if let Some(path) = slab.path() {
        sink(PlaneOut::UpPath(path));
        if f & sf::UP_ORIGIN_PATH != 0 {
            sink(PlaneOut::UpOriginPath);
        }
    }
    // A walk that would hand over nothing is not made: the validator saw which directions and message
    // classes the slots state.
    if upstream || slab.has_upstream_pair() {
        for (name, val, pair) in slab.pairs() {
            let is_up = pair.flags & pair_flags::UPSTREAM != 0
                || (upstream && pair.flags & pair_flags::TRAILER == 0);
            if is_up {
                sink(header(name, val, pair.known_id));
            }
        }
    }
    if f & sf::UP_BODY_UNCHANGED != 0 {
        sink(PlaneOut::UpBodyUnchanged);
    } else if f & sf::UP_BODY != 0 {
        sink(PlaneOut::UpBody(slab.bytes_span(hdr.body)));
    }
    if f & sf::UP_OPEN != 0 {
        sink(PlaneOut::UpOpen);
    }
    if pmask & (1u16 << part_cls::PLANE_UP_MSG) != 0 {
        for part in slab.parts() {
            if part.cls == part_cls::PLANE_UP_MSG {
                sink(PlaneOut::UpMsg {
                    flags: part.flags,
                    bytes: slab.bytes_span(part.bytes),
                });
            }
        }
    }
    if f & sf::UP_END != 0 {
        sink(PlaneOut::UpEnd);
    }
    if f & sf::UP_CUT != 0 {
        sink(PlaneOut::UpCut);
    }

    if f & sf::RESPOND != 0 {
        sink(PlaneOut::Respond { status: hdr.status });
    }
    if !upstream && slab.has_client_header_pair() {
        for (name, val, pair) in slab.pairs() {
            if pair.flags & (pair_flags::UPSTREAM | pair_flags::TRAILER) == 0 {
                sink(header(name, val, pair.known_id));
            }
        }
    }
    if f & sf::CL_BODY_UNCHANGED != 0 {
        sink(PlaneOut::BodyUnchanged);
    } else if f & sf::BODY != 0 {
        sink(PlaneOut::Body(slab.bytes_span(hdr.body)));
    }
    if pmask & (1u16 << part_cls::PLANE_MSG) != 0 {
        for part in slab.parts() {
            if part.cls == part_cls::PLANE_MSG {
                sink(PlaneOut::Msg {
                    flags: part.flags,
                    bytes: slab.bytes_span(part.bytes),
                });
            }
        }
    }
    if f & sf::TRAILERS != 0 {
        sink(PlaneOut::Trailers);
        if slab.has_trailer_pair() {
            for (name, val, pair) in slab.pairs() {
                if pair.flags & pair_flags::TRAILER != 0 {
                    sink(header(name, val, pair.known_id));
                }
            }
        }
    }
    if f & sf::END != 0 {
        sink(PlaneOut::End);
    }

    for fl in slab.facts() {
        let v = if fl.kind == fact_kind::TEXT {
            FactRef::Text(slab.str_span(Span::unpack_u64(fl.value)))
        } else {
            FactRef::U(fl.value)
        };
        sink(fact(fl.key, v));
    }
    for (thing, total_micros) in slab.usage() {
        sink(PlaneOut::Ledger {
            thing,
            total_micros,
        });
    }
    if f & sf::LEDGER_UNREAD_UNREADABLE != 0 {
        sink(PlaneOut::LedgerUnread {
            reason: crate::records::ledger::LU_UNREADABLE,
        });
    } else if f & sf::LEDGER_UNREAD_TRUNCATED != 0 {
        sink(PlaneOut::LedgerUnread {
            reason: crate::records::ledger::LU_TRUNCATED,
        });
    }
    if f & sf::HAS_WAKE_AT != 0 {
        sink(PlaneOut::WakeAt(hdr.wake_at));
    }

    if hdr.n_ext > 0 {
        let mut replay_seen = init_seen(cx.call, cx.declaration);
        // Replay validated `ext_at` items into `sink` and `record`.
        let mut deliver = |held: Held<'o>| match held {
            Held::Out(out) => sink(out),
            Held::Metric(obs) => record(obs),
        };
        for rec in ext_recs {
            let rec = rec.map_err(fault)?;
            if rec.tag == g::METRIC && cx.call != Call::Channel {
                let obs = crate::host_side::answer::decode_metric(rec.body)
                    .map_err(FaultReason::BadRecords)?;
                deliver(Held::Metric(obs));
                continue;
            }
            let out = match rec.tag {
                t::PROJECT_FIELD => project_field(&rec, cx.declaration, &mut replay_seen, notes)?,
                t::CONTENT => content(&rec, cx.declaration).map_err(fault)?,
                t::OUTPUT => output(&rec, cx.declaration).map_err(fault)?,
                t::OUTPUT_UNREAD => output_unread(&rec, cx.declaration).map_err(fault)?,
                g::FACT | g::FACT_TEXT if fact_key(&rec).map_err(fault)? == p::W_NEEDS => {
                    need(&rec, cx.declaration).map_err(fault)?
                }
                _ => item(&rec).map_err(fault)?,
            };
            deliver(Held::Out(out));
        }
    }

    if f & sf::FINISH != 0 {
        sink(PlaneOut::Finish);
    }
    if f & sf::FINISH_CLOSED != 0 {
        sink(PlaneOut::FinishClosed);
    }
    Ok(())
}

sdk_one! {
    #[inline] fn plane_flag_masks(call: Call, decl: Declaration<'_>, s: &Seen, (upstream, inline, flow): (bool, bool, bool)) -> (u32, u32) { use crate::slab::flags as sf; let add = decl.additions(); let known = (sf::UP_ORIGIN_PATH * u32::from(add.knows(t::UP_ORIGIN_PATH))) | (sf::UP_BODY_UNCHANGED * u32::from(add.knows(t::UP_BODY_UNCHANGED))) | (sf::CL_BODY_UNCHANGED * u32::from(add.knows(t::CL_BODY_UNCHANGED))) | (sf::FINISH_CLOSED * u32::from(add.knows(t::FINISH_CLOSED))); let allowed = sf::FORWARD | sf::FWD_STREAM | sf::RESPOND | sf::BODY | sf::TRAILERS | sf::END | sf::FINISH | sf::BODY_SECRET | sf::LEDGER_UNREAD_UNREADABLE | sf::LEDGER_UNREAD_TRUNCATED | (sf::HAS_PATH * u32::from(s.head)) | (sf::UP_ORIGIN_PATH * u32::from(s.head && (upstream || inline || flow))) | (sf::UP_BODY_UNCHANGED * u32::from(call == Call::Upstream || inline)) | (sf::CL_BODY_UNCHANGED * u32::from(call == Call::Piece(p::FROM_UPSTREAM) && s.piece_has_body)) | ((sf::FINISH_CLOSED | sf::HAS_WAKE_AT) * u32::from(flow)) | ((sf::UP_BODY | sf::UP_END | sf::UP_CUT) * u32::from(call != Call::Request || inline)) | (sf::UP_OPEN * u32::from(call == Call::Upstream)); (allowed, known) }
    #[inline] fn seed_seen_flags(call: Call, f: u32, method_id: u16, s: &mut Seen) { use crate::slab::{flags as sf, method}; s.up |= f & (sf::UP_ORIGIN_PATH | sf::UP_BODY_UNCHANGED | sf::UP_BODY | sf::UP_OPEN | sf::UP_END | sf::UP_CUT | sf::HAS_PATH) != 0 || method_id != method::NONE; s.client |= f & (sf::CL_BODY_UNCHANGED | sf::RESPOND | sf::BODY | sf::TRAILERS | sf::END) != 0; s.up_body_unchanged |= f & sf::UP_BODY_UNCHANGED != 0; s.cl_body_unchanged |= f & sf::CL_BODY_UNCHANGED != 0; s.finish_closed |= f & sf::FINISH_CLOSED != 0; s.cl_body |= f & sf::BODY != 0; s.trailers |= f & sf::TRAILERS != 0; s.up_body |= f & sf::UP_BODY != 0; s.open_body |= f & sf::UP_OPEN != 0; s.needs_session |= f & sf::HAS_WAKE_AT != 0; s.usage_unread |= f & (sf::LEDGER_UNREAD_UNREADABLE | sf::LEDGER_UNREAD_TRUNCATED) != 0; if f & sf::END != 0 { s.render = 4; } else if f & sf::TRAILERS != 0 { s.render = 3; } else if call == Call::Render { if f & sf::BODY != 0 { s.render = 2; } else if f & sf::RESPOND != 0 { s.render = 1; } } }
}

#[cold]
fn first_flag_fault(f: u32, allowed: u32, known: u32, method_id: u16, head: bool) -> FaultReason {
    use crate::slab::{flags as sf, method};
    const TABLE: [(u32, u16, bool); 9] = [
        (sf::UP_ORIGIN_PATH, t::UP_ORIGIN_PATH, true),
        (sf::UP_BODY_UNCHANGED, t::UP_BODY_UNCHANGED, true),
        (sf::CL_BODY_UNCHANGED, t::CL_BODY_UNCHANGED, true),
        (sf::FINISH_CLOSED, t::FINISH_CLOSED, true),
        (sf::UP_BODY, t::UP_BODY, false),
        (sf::UP_OPEN, t::UP_OPEN, false),
        (sf::UP_END, t::UP_END, false),
        (sf::UP_CUT, t::UP_CUT, false),
        (sf::HAS_WAKE_AT, t::WAKE_AT, false),
    ];
    for (bit, tag, is_added) in TABLE {
        if bit == sf::HAS_WAKE_AT && !head && (f & sf::HAS_PATH != 0 || method_id != method::NONE) {
            return misplaced(if method_id != method::NONE {
                g::H_METHOD
            } else {
                g::H_PATH
            });
        }
        if f & bit != 0 {
            if is_added && known & bit == 0 {
                return FaultReason::UnknownTag(tag);
            }
            if allowed & bit == 0 {
                return misplaced(tag);
            }
        }
    }
    misplaced(g::ANSWER_SLAB)
}

/// Retired plane record tag encountered in a refused answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetiredWord {
    Tag(u16),
}

/// Returns the first retired plane tag at top level in `recs`, if any.
pub fn retired_word(recs: Records<'_>) -> Option<RetiredWord> {
    recs.filter_map(Result::ok).find_map(|rec| {
        p::RETIRED_TAGS
            .contains(&rec.tag)
            .then_some(RetiredWord::Tag(rec.tag))
    })
}

sdk_one! {
    /// A plane's JUDGE names one of the five classes, never the operator's own (BUSBAR-6014), and no flag but the two.
    fn judge_ok(j: &p::JudgeRec) -> bool { use crate::need::egress::{LOOPBACK_ALLOWED, OPERATOR_INFRASTRUCTURE}; j.class <= LOOPBACK_ALLOWED && j.class != OPERATOR_INFRASTRUCTURE && j.flags & !(p::JUDGE_RESOLVE | p::JUDGE_REFUSE_PRIVATE) == 0 }
    const PLANE_TAG_BASE: u16 = 0x0100;
    const fn tag_bitset(tags: &[u16]) -> [u64; 8] { let mut bits = [0u64; 8]; let mut i = 0; while i < tags.len() { let off = tags[i].wrapping_sub(PLANE_TAG_BASE) as usize; assert!(off < 512, "plane tag outside 0x0100..=0x02FF bitset window"); bits[off >> 6] |= 1u64 << (off & 63); i += 1; } bits }
    #[inline] const fn bitset_has(bits: &[u64; 8], tag: u16) -> bool { let off = tag.wrapping_sub(PLANE_TAG_BASE) as usize; off < 512 && (bits[off >> 6] & (1u64 << (off & 63))) != 0 }
    const ADDED_BITS: [u64; 8] = tag_bitset(p::tag::ADDED_LIST);
    const RETIRED_BITS: [u64; 8] = tag_bitset(&rt::RECORDS);
}

/// Walks and validates every record in `recs`, enforcing envelope, placement, revision, and cross-record rules.
pub fn walk<'o>(
    call: Call,
    demux: bool,
    declaration: Declaration<'o>,
    recs: Records<'o>,
    notes: &mut dyn Notes,
    sink: &mut dyn FnMut(Held<'o>),
) -> Result<(), FaultReason> {
    let mut s = init_seen(call, declaration);
    for rec in recs {
        let rec = rec.map_err(fault)?;
        walk_one_record(call, demux, declaration, &mut s, &rec, notes, sink)?;
    }
    finish_seen(call, &s)
}

/// Enforces per-call record placement rules for one record.
pub fn place(call: Call, s: &mut Seen, rec: &Rec<'_>) -> Result<(), FaultReason> {
    let tag = rec.tag;
    let bad = Err(misplaced(tag));
    let protocol_slot = core::mem::take(&mut s.protocol_slot);
    let origin_slot = core::mem::take(&mut s.origin_slot);
    if call == Call::Channel {
        match tag {
            t::CHANNEL if !core::mem::replace(&mut s.channel, true) => {}
            g::FACT | g::FACT_TEXT => {}
            _ => return bad,
        }
    }
    if s.trailers && s.render == 3 && tag != g::PAIR && tag != t::END {
        return bad;
    }
    if call == Call::Render {
        s.render = match (s.render, tag) {
            (0, t::RESPOND) | (1, g::PAIR) => 1,
            (1, t::BODY) => 2,
            (1 | 2, t::TRAILERS) | (3, g::PAIR) => 3,
            (1..=3, t::END) => 4,
            _ => return bad,
        };
        s.trailers |= tag == t::TRAILERS;
        return Ok(());
    }
    let session = !matches!(call, Call::Rewrite | Call::Demux | Call::Tick);
    let flow = matches!(call, Call::Request | Call::Piece(_));
    let upstream = matches!(call, Call::Upstream | Call::Probe);
    let inline = call == Call::Request && s.forward && s.inline_ok;
    let ok = match tag {
        g::METRIC => true,
        g::FACT | g::FACT_TEXT => call != Call::Demux && call != Call::Tick,
        g::LEDGER | t::AUDIT => session,
        g::LEDGER_UNREAD => session && !core::mem::replace(&mut s.usage_unread, true),
        t::RUN_USAGE => session && !core::mem::replace(&mut s.run_usage, true),
        t::STORE | t::DELETE => flow || call == Call::End,
        // A held PUSH (its tail opens with PUSH_REF): a request, piece or end answer's, once; never a tick's.
        t::PUSH if held_push(rec) => {
            (flow || call == Call::End) && !core::mem::replace(&mut s.held_push, true)
        }
        t::PUSH => flow || call == Call::End || call == Call::Tick,
        t::PUSH_TARGET => flow,
        t::EMIT => session || call == Call::Tick,
        t::SIGHT => flow || call == Call::End,
        t::COMMIT | t::WAKE_AT | t::DETACH | t::SIGNAL | t::FINISH | t::HANDLE => flow,
        t::FINISH_CLOSED => flow && !core::mem::replace(&mut s.finish_closed, true),
        t::RESPOND | t::MSG | t::END | t::TRAILERS => flow,
        t::BODY => flow && !s.cl_body_unchanged,
        t::CL_BODY_UNCHANGED => {
            call == Call::Piece(p::FROM_UPSTREAM)
                && s.piece_has_body
                && !s.cl_body
                && !core::mem::replace(&mut s.cl_body_unchanged, true)
        }
        t::FORWARD => call == Call::Request || call == Call::Piece(p::FROM_CORE),
        t::UP_CARRIER => upstream || inline,
        t::T_PROTOCOL => protocol_slot,
        t::UP_ORIGIN_PATH => origin_slot,
        t::RESOURCE_ECHO => {
            call == Call::Upstream && !core::mem::replace(&mut s.resource_echo, true)
        }
        g::H_METHOD | g::H_PATH | t::UP_SCOPE => s.head && (upstream || flow),
        g::PAIR => upstream || flow,
        t::UP_BODY => (upstream || flow) && !s.up_body_unchanged,
        t::UP_BODY_UNCHANGED => {
            (call == Call::Upstream || inline)
                && s.up_exchange == 0
                && !s.up_body
                && !s.up_msg
                && !s.open_body
                && !core::mem::replace(&mut s.up_body_unchanged, true)
        }
        t::UP_MSG => (upstream || flow) && !s.up_body_unchanged,
        t::UP_END | t::UP_NEW | t::EX_MSG | t::UP_CUT => upstream || flow,
        // The open body is stated once, in the `upstream` answer on exchange 0 (the kernel checks its session).
        t::UP_OPEN => {
            call == Call::Upstream
                && s.up_exchange == 0
                && !s.up_body_unchanged
                && !core::mem::replace(&mut s.open_body, true)
        }
        g::CONVERSATION | t::PROJECT_FIELD | t::CONTENT => call == Call::Request,
        // OUTPUT-GATE: every client-delivery path can state what its gates must screen:
        // local request answers, command replies, carrier deliveries and duplex pieces.
        // The final cross-record checks still require client records or END.
        t::OUTPUT => flow && !core::mem::replace(&mut s.output, true),
        // OUTPUT-GATE: as OUTPUT, once per answer: the answer hands out content its OUTPUT does not state.
        t::OUTPUT_UNREAD => flow && !core::mem::replace(&mut s.unread, true),
        t::ATTEMPT => call == Call::Upstream || call == Call::Piece(p::FROM_UPSTREAM),
        t::CHANNEL => flow || call == Call::Probe || call == Call::Channel,
        t::LOOKUP | t::ENTITLE | t::JUDGE | t::TRUST => flow,
        t::WORK | t::RENDEZVOUS | t::CH_READY | t::I_ISSUE_FOR_RESOURCE => flow,
        t::MEMBER_SET_HEALTH | t::CREDENTIAL => flow,
        t::DEMUX => call == Call::Demux && !core::mem::replace(&mut s.demux, true),
        _ => return Err(FaultReason::UnknownTag(tag)),
    };
    if !ok {
        return bad;
    }
    match tag {
        t::RESPOND | t::MSG => s.client = true,
        t::BODY => {
            s.client = true;
            s.cl_body = true;
        }
        t::CL_BODY_UNCHANGED => s.client = true,
        t::DETACH => s.detach = true,
        t::TRAILERS => {
            if core::mem::replace(&mut s.trailers, true) {
                return bad;
            }
            s.client = true;
            s.render = 3;
        }
        t::END => {
            s.client = true;
            s.render = 4;
        }
        t::FORWARD => {
            if core::mem::replace(&mut s.forward, true) {
                return bad;
            }
            if call == Call::Request && s.inline_ok {
                s.head = true;
            }
        }
        t::UP_NEW => {
            let up_new = rec.pod::<p::UpNew>().map_err(fault)?;
            s.head = true;
            s.up = true;
            s.up_exchange = up_new.exchange;
            s.up_body = false;
            s.up_msg = false;
            s.up_body_unchanged = false;
            s.protocol_slot = up_new.carrier == p::CARRIER_DEFAULT;
        }
        t::UP_CARRIER => {
            s.up = true;
            s.protocol_slot =
                rec.pod::<p::UpCarrier>().map_err(fault)?.carrier == p::CARRIER_DEFAULT;
        }
        g::H_PATH => {
            s.up = true;
            s.origin_slot = p::origin_path_ok(rec.body);
        }
        t::RESOURCE_ECHO | t::T_PROTOCOL | g::H_METHOD | t::UP_SCOPE => s.up = true,
        g::PAIR if call == Call::Upstream => s.up = true,
        t::UP_BODY => {
            s.up = true;
            s.up_body = true;
        }
        t::UP_MSG => {
            s.up = true;
            s.up_msg = true;
        }
        t::UP_BODY_UNCHANGED | t::UP_END | t::UP_CUT | t::EX_MSG | t::UP_OPEN => s.up = true,
        t::UP_ORIGIN_PATH => s.up = true,
        t::LOOKUP | t::ENTITLE | t::JUDGE | t::TRUST => s.intent = true,
        t::RENDEZVOUS => {
            s.intent = true;
            if matches!(call, Call::Request | Call::Piece(p::FROM_CORE))
                && rec.pod_tail::<p::RendezvousRec>().map_err(fault)?.0.flags == p::RV_ACCEPT
            {
                // Wants following an accept belong to that accept alone; reject a second accept after them.
                if s.accept_stated {
                    return bad;
                }
                s.accepted_twice |= core::mem::replace(&mut s.accepted, true);
            }
        }
        t::WORK if rec.pod_tail::<p::WorkRec>().map_err(fault)?.0.op == p::WORK_OPEN => {
            s.work_opens = s.work_opens.saturating_add(1);
        }
        t::WORK | t::CHANNEL => s.intent = true,
        t::I_ISSUE_FOR_RESOURCE | t::MEMBER_SET_HEALTH | t::CREDENTIAL => s.intent = true,
        // DATA-PUSH-HELD-TARGET: both are answered by core (P_PUSH) before anything else.
        t::PUSH_TARGET => s.intent = true,
        t::PUSH if held_push(rec) => s.intent = true,
        t::COMMIT | t::WAKE_AT | t::CH_READY | t::SIGHT | t::PUSH => s.needs_session = true,
        t::ATTEMPT => {
            let a: p::AttemptRec = rec.pod_tail::<p::AttemptRec>().map_err(fault)?.0;
            if a.class == p::FC_CHALLENGE && s.fc_challenge_unknown {
                return bad;
            }
            let decline = a.verdict == p::ATT_DECLINE;
            if decline != (call == Call::Upstream) {
                return bad;
            }
            if decline && core::mem::replace(&mut s.decline, true) {
                return bad;
            }
            s.continues_walk |= matches!(a.verdict, p::ATT_RETRY | p::ATT_HARD);
            s.no_client |= matches!(a.verdict, p::ATT_RETRY | p::ATT_HARD | p::ATT_DECLINE);
        }
        g::FACT | g::FACT_TEXT => {
            let (fact, text) = rec.pod_tail::<FactTextRec>().map_err(fault)?;
            let key = fact.key;
            if key == p::W_PROVIDER && s.provider_unknown {
                return bad;
            }
            if key == p::F_MEMBER_REFUSAL
                && (s.member_refusal_unknown
                    || tag != g::FACT_TEXT
                    || text.is_empty()
                    || text.len() > p::MEMBER_REFUSAL_MAX
                    || call != Call::Piece(p::FROM_UPSTREAM)
                    || core::mem::replace(&mut s.member_refusal, true))
            {
                return bad;
            }
            if key == p::F_ASK_PENDING {
                let value = match tag {
                    g::FACT => rec.pod::<FactRec>().map_err(fault)?.value,
                    _ => return bad,
                };
                if s.ask_pending_unknown
                    || value > 1
                    || !matches!(call, Call::Piece(p::FROM_UPSTREAM | p::FROM_CORE))
                    || core::mem::replace(&mut s.ask_pending, true)
                {
                    return bad;
                }
                s.ask_pending_set = value == 1;
            }
            if is_want(key) {
                if !s.forward && !s.accepted {
                    if key != p::W_NEEDS || call != Call::Piece(p::FROM_UPSTREAM) {
                        return bad;
                    }
                    s.raised = true;
                } else if !s.forward {
                    if s.accepted_twice {
                        return bad;
                    }
                    s.accept_stated = true;
                    let read = match key {
                        p::W_MEMBER | p::W_UPSTREAM | p::W_STICKY => tag == g::FACT_TEXT,
                        p::W_STREAM | p::W_SIGHT => tag == g::FACT,
                        p::W_NEEDS => {
                            s.accept_needs += 1;
                            s.accept_needs <= ACCEPT_NEEDS_MAX
                        }
                        _ => false,
                    };
                    if !read {
                        return bad;
                    }
                    if key == p::W_STICKY && text.len() > STICKY_KEY_MAX {
                        return bad;
                    }
                    if key != p::W_NEEDS {
                        let bit = 1_u32 << (key & 0x1F);
                        if s.accept_keys & bit != 0 {
                            return bad;
                        }
                        s.accept_keys |= bit;
                    }
                }
                if key == p::W_PROVIDER
                    && (tag != g::FACT_TEXT || core::mem::replace(&mut s.provider, true))
                {
                    return bad;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// One record as its `PlaneOut` item, with its pod and tail rules (§8.6).
pub fn item<'o>(rec: &Rec<'o>) -> Result<PlaneOut<'o>, RecErr> {
    let body = rec.body;
    let empty = |o: PlaneOut<'o>| {
        if body.is_empty() {
            Ok(o)
        } else {
            Err(RecErr::Size)
        }
    };
    Ok(match rec.tag {
        t::RESOURCE_ECHO => PlaneOut::ResourceEcho(
            crate::resource_admission::echo_record(*rec).map_err(|_| RecErr::Size)?,
        ),
        t::RESPOND => {
            let r: p::Respond = rec.pod()?;
            let status = u16::try_from(r.status).map_err(|_| RecErr::Size)?;
            check((100..=599).contains(&status))?;
            PlaneOut::Respond { status }
        }
        g::PAIR => {
            let (name, value) = rec.pair()?;
            PlaneOut::Header(name, value)
        }
        t::BODY => PlaneOut::Body(body),
        t::CL_BODY_UNCHANGED => empty(PlaneOut::BodyUnchanged)?,
        t::MSG | t::UP_MSG => {
            let (m, bytes) = rec.pod_tail::<p::MsgRec>()?;
            check(m.flags & !MSG_BITS == 0 && m._r == 0)?;
            if rec.tag == t::MSG {
                PlaneOut::Msg {
                    flags: m.flags,
                    bytes,
                }
            } else {
                PlaneOut::UpMsg {
                    flags: m.flags,
                    bytes,
                }
            }
        }
        t::END => empty(PlaneOut::End)?,
        t::TRAILERS => empty(PlaneOut::Trailers)?,
        t::FORWARD => {
            let f: p::Forward = rec.pod()?;
            check(f.flags & !p::FWD_STREAM == 0 && f._r == 0)?;
            PlaneOut::Forward {
                stream: f.flags & p::FWD_STREAM != 0,
            }
        }
        g::FACT => {
            let f: FactRec = rec.pod()?;
            check(f._r == 0)?;
            fact(f.key, FactRef::U(f.value))
        }
        g::FACT_TEXT => {
            let (f, text) = rec.pod_tail::<FactTextRec>()?;
            check(f._r == 0)?;
            fact(f.key, FactRef::Text(utf8(text)?))
        }
        t::UP_CARRIER => {
            let c: p::UpCarrier = rec.pod()?;
            check(plane_carrier(c.carrier) && c.outbound <= p::OUTBOUND_NONE)?;
            PlaneOut::UpCarrier {
                carrier: c.carrier,
                outbound: c.outbound,
            }
        }
        t::T_PROTOCOL => {
            // `[a-z][a-z0-9.+-]{0,31}` (E01-NAMES).
            let word = rec.text()?;
            let b = word.as_bytes();
            check(
                (1..=32).contains(&b.len())
                    && b[0].is_ascii_lowercase()
                    && b.iter().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || b".+-".contains(c)
                    }),
            )?;
            PlaneOut::UpProtocol(word)
        }
        g::H_METHOD => PlaneOut::UpMethod(rec.text()?),
        g::H_PATH => PlaneOut::UpPath(rec.text()?),
        t::UP_SCOPE => PlaneOut::UpScope(rec.text()?),
        t::UP_BODY => PlaneOut::UpBody(body),
        t::UP_BODY_UNCHANGED => empty(PlaneOut::UpBodyUnchanged)?,
        t::UP_END => empty(PlaneOut::UpEnd)?,
        t::UP_CUT => empty(PlaneOut::UpCut)?,
        t::UP_OPEN => empty(PlaneOut::UpOpen)?,
        t::UP_ORIGIN_PATH => empty(PlaneOut::UpOriginPath)?,
        t::UP_NEW => {
            let n: p::UpNew = rec.pod()?;
            check(n.exchange >= 1 && plane_carrier(n.carrier))?;
            check(n.outbound <= p::OUTBOUND_NONE && n._r == 0)?;
            PlaneOut::UpNew {
                exchange: n.exchange,
                carrier: n.carrier,
                outbound: n.outbound,
            }
        }
        t::EX_MSG => {
            let (m, bytes) = rec.pod_tail::<p::ExMsg>()?;
            check(m.flags & !(MSG_BITS | p::MSG_ASK | p::MSG_FLUSH | p::MSG_PACED) == 0)?;
            // D-MEDIA-GENERIC-PATH: a flush is its flags word alone with no payload; a paced frame is a text or
            // binary frame, never an ask. Whether the stream is a media stream of a rendezvous exchange is core's
            // to judge (the kernel's write of EX_MSG: FAULT anywhere else).
            check(m.flags & p::MSG_FLUSH == 0 || (m.flags == p::MSG_FLUSH && bytes.is_empty()))?;
            check(
                m.flags & p::MSG_PACED == 0
                    || (m.flags & p::MSG_ASK == 0 && m.flags & (p::MSG_TEXT | p::MSG_BINARY) != 0),
            )?;
            PlaneOut::ExMsg {
                exchange: m.exchange,
                flags: m.flags,
                stream: m.stream,
                bytes,
            }
        }
        g::CONVERSATION => PlaneOut::Conversation(body),
        g::LEDGER_UNREAD => PlaneOut::LedgerUnread {
            reason: crate::host_side::answer::decode_ledger_unread(body)?,
        },
        g::LEDGER => {
            let row = crate::host_side::answer::decode_ledger_row(body)?;
            PlaneOut::Ledger {
                thing: row.thing,
                total_micros: row.total_micros,
            }
        }
        t::ATTEMPT => {
            let (a, reason) = rec.pod_tail::<p::AttemptRec>()?;
            check((p::ATT_OK..=p::ATT_DECLINE).contains(&a.verdict))?;
            check(a.class <= p::FC_CHALLENGE)?;
            PlaneOut::Attempt {
                verdict: a.verdict,
                class: a.class,
                retry_after_s: a.retry_after_s,
                reason: utf8(reason)?,
            }
        }
        t::AUDIT => {
            let (a, tail) = rec.pod_tail::<p::AuditRec>()?;
            let n = usize::try_from(a.action_len).map_err(|_| RecErr::Size)?;
            let (action, resource) = tail.split_at_checked(n).ok_or(RecErr::Size)?;
            check((p::AUDIT_APPLIED..=p::AUDIT_DEGRADED).contains(&a.verdict))?;
            check(resource.len() <= 256)?;
            PlaneOut::Audit {
                verdict: a.verdict,
                action: class_text(action)?,
                resource: utf8(resource)?,
            }
        }
        t::RUN_USAGE => PlaneOut::RunUsage(decode_run_usage(body)?),
        t::LOOKUP => {
            let (l, key) = rec.pod_tail::<p::LookupRec>()?;
            let chain = l.flags & p::LK_CHAIN != 0;
            check(l.flags & !(p::LK_PREFIX | p::LK_CALLER | p::LK_CHAIN) == 0)?;
            // `LK_CHAIN` appends an 8-byte `after` cursor to the key and is incompatible with `LK_PREFIX`.
            check(
                !(chain && l.flags & p::LK_PREFIX != 0) && key.len() > if chain { 8 } else { 0 },
            )?;
            PlaneOut::Lookup {
                flags: l.flags,
                limit: l.limit,
                key,
            }
        }
        t::STORE => {
            let (st, tail) = rec.pod_tail::<p::StoreRec>()?;
            check(st.flags & !(p::LK_CALLER | p::LK_CHAIN | p::LK_RETAIN) == 0)?;
            check(st.flags & p::LK_CHAIN == 0 || st.flags & p::LK_RETAIN == 0)?;
            let (key, value) = split(tail, st.key_len)?;
            check(!key.is_empty())?;
            PlaneOut::Store {
                flags: st.flags,
                ttl_s: st.ttl_s,
                key,
                value,
            }
        }
        t::DELETE => {
            let (d, key) = rec.pod_tail::<U32Rec>()?;
            check(d.value & !p::LK_CALLER == 0 && d._r == 0 && !key.is_empty())?;
            PlaneOut::Delete {
                flags: d.value,
                key,
            }
        }
        t::PUSH if held_push(rec) => {
            let (push, tail) = rec.pod_tail::<p::PushRec>()?;
            let recs = Records::new(tail);
            order(recs, &[(t::PUSH_REF, 1, 1), (t::BODY, 1, 1)])?;
            PlaneOut::PushHeld {
                ttl_s: push.ttl_s,
                recs,
            }
        }
        t::PUSH_TARGET => {
            let (target, tail) = rec.pod_tail::<p::PushTargetRec>()?;
            let recs = Records::new(tail);
            match target.flags {
                0 => order(
                    recs,
                    &[
                        (g::H_METHOD, 1, 1),
                        (t::PUSH_URL, 1, 1),
                        (t::PUSH_TRUST, 0, 1),
                        (t::PUSH_REF, 1, 1),
                        (g::PAIR, 0, usize::MAX),
                    ],
                )?,
                p::PT_DELETE => order(recs, &[(t::PUSH_REF, 1, 1)])?,
                _ => return Err(RecErr::Size),
            }
            PlaneOut::PushTarget {
                check: target.check,
                flags: target.flags,
                ttl_s: target.ttl_s,
                recs,
            }
        }
        t::PUSH => {
            let (push, tail) = rec.pod_tail::<p::PushRec>()?;
            let recs = Records::new(tail);
            order(
                recs,
                &[
                    (g::H_METHOD, 1, 1),
                    (t::PUSH_URL, 1, 1),
                    // PUSH-CORE: the operator CA handle and the plane's own reference, each optional, once.
                    (t::PUSH_TRUST, 0, 1),
                    (t::PUSH_REF, 0, 1),
                    (g::PAIR, 0, usize::MAX),
                    (t::BODY, 1, 1),
                ],
            )?;
            PlaneOut::Push {
                ttl_s: push.ttl_s,
                recs,
            }
        }
        t::WAKE_AT => PlaneOut::WakeAt(rec.pod::<p::WakeAt>()?.mono_ns),
        t::DETACH => {
            let (d, key) = rec.pod_tail::<p::DetachRec>()?;
            check(d._r == 0)?;
            PlaneOut::Detach {
                ttl_s: d.ttl_s,
                flags: d.flags,
                key,
            }
        }
        t::SIGNAL => {
            let (sg, key) = rec.pod_tail::<p::SignalRec>()?;
            check(sg.flags & !p::LK_CALLER == 0 && sg._r == 0)?;
            PlaneOut::Signal {
                flags: sg.flags,
                key,
            }
        }
        t::FINISH => empty(PlaneOut::Finish)?,
        t::FINISH_CLOSED => empty(PlaneOut::FinishClosed)?,
        t::HANDLE => {
            // TEXT, 1..=128 bytes, the bound of a CHANNEL key; a SIGNAL or DETACH key has none of its own.
            let handle = rec.text()?;
            check((1..=128).contains(&handle.len()))?;
            PlaneOut::Handle(handle)
        }
        t::COMMIT => {
            let (c, tail) = rec.pod_tail::<p::CommitRec>()?;
            let ops = Records::new(tail);
            commit_ops(ops)?;
            PlaneOut::Commit {
                check: c.check,
                ops,
            }
        }
        t::SIGHT => {
            let (hdr, tail) = rec.pod_tail::<p::SightRec>()?;
            check(hdr._r == 0 && hdr.flags & !(p::SIGHT_RAW_JSON | p::SIGHT_STALE) == 0)?;
            let mut n = Nested::new(tail);
            let party = n.text(t::TR_PARTY, 1)?.ok_or(RecErr::Size)?;
            let raw_json = hdr.flags & p::SIGHT_RAW_JSON != 0;
            let catalog = n.one(t::TR_CATALOG)?.map(digest).transpose()?;
            let manifest_doc = if raw_json {
                match n.one(t::TR_MANIFEST_DOC)? {
                    Some(doc) => {
                        check(!doc.is_empty())?;
                        Some(doc)
                    }
                    None => None,
                }
            } else {
                None
            };
            let items = n.rest();
            for item in items {
                let item = item?;
                match item.tag {
                    t::TR_ITEM => {
                        digest(item.pair()?.1)?;
                    }
                    t::TR_MANIFEST_ITEM if raw_json => {
                        let (name, body) = item.pair()?;
                        check(!name.is_empty() && !body.is_empty())?;
                    }
                    _ => return Err(RecErr::Size),
                }
            }
            PlaneOut::Sight {
                party,
                flags: hdr.flags,
                catalog,
                manifest_doc,
                items,
            }
        }
        t::TRUST => match read_trust(rec)? {
            TrustRead::Verify {
                check,
                party,
                payload,
                signatures,
            } => PlaneOut::TrustVerify {
                check,
                party,
                payload,
                signatures,
            },
            TrustRead::Query {
                check,
                op,
                party,
                item,
            } => PlaneOut::Trust {
                check,
                op,
                party,
                item,
            },
        },
        t::ENTITLE => {
            let (e, grant) = rec.pod_tail::<p::EntitleRec>()?;
            let grant = utf8(grant)?;
            check(!grant.is_empty())?;
            PlaneOut::Entitle {
                check: e.check,
                grant,
            }
        }
        t::JUDGE => {
            let (j, dest) = rec.pod_tail::<p::JudgeRec>()?;
            check(judge_ok(&j))?;
            PlaneOut::Judge {
                check: j.check,
                class: j.class,
                flags: j.flags,
                dest: utf8(dest)?,
            }
        }
        t::RENDEZVOUS => {
            let (r, text) = rec.pod_tail::<p::RendezvousRec>()?;
            check(r.flags == p::RV_ACCEPT || r.flags == p::RV_REMOTE)?;
            PlaneOut::Rendezvous {
                exchange: r.exchange,
                flags: r.flags,
                description: utf8(text)?,
            }
        }
        t::CREDENTIAL => {
            use crate::need::credential::{MINT, REVOKE};
            let (head, argument) = rec.pod_tail::<p::CredentialRec>()?;
            check(matches!(head.flags, MINT | REVOKE) && !argument.is_empty())?;
            PlaneOut::Credential {
                check: head.check,
                flags: head.flags,
                argument,
            }
        }
        t::MEMBER_SET_HEALTH => {
            // The member-set name: 1..=128 bytes of UTF-8 (the bound of the IF's other key texts). Core checks the
            // member set is one of this instance's when it answers.
            let (pr, set) = rec.pod_tail::<p::MemberSetRec>()?;
            check(pr._r == 0 && (1..=128).contains(&set.len()))?;
            PlaneOut::MemberSetHealth {
                check: pr.check,
                set: utf8(set)?,
            }
        }

        t::I_ISSUE_FOR_RESOURCE => {
            let i = read_issue(rec)?;
            PlaneOut::IssueForResource {
                check: i.check,
                flags: i.flags,
                ttl_s: i.ttl_s,
                resource: i.resource,
                record: i.record,
            }
        }
        t::CHANNEL => {
            let c = read_channel(rec)?;
            PlaneOut::Channel {
                exchange: c.exchange,
                // Core's held-request channel is core's own carrier number, never a plugin's.
                carrier: if c.held {
                    core_carrier::HTTP
                } else {
                    c.carrier
                },
                flags: c.flags,
                framing: c.framing,
                key: c.key,
                head: c.head,
            }
        }
        t::CH_READY => {
            let (u, tail) = rec.pod_tail::<U32Rec>()?;
            check(u._r == 0)?;
            PlaneOut::ChReady {
                exchange: u.value,
                tail,
            }
        }
        t::DEMUX => {
            let (dx, tail) = rec.pod_tail::<p::DemuxRec>()?;
            demux_rules(&dx, tail)?;
            PlaneOut::Demux {
                slot: dx.slot,
                flags: dx.flags,
                tail,
            }
        }
        t::EMIT => {
            let (e, bytes) = rec.pod_tail::<p::EmitRec>()?;
            check(e.carrier != 0)?;
            PlaneOut::Emit {
                carrier: e.carrier,
                bytes,
            }
        }
        t::WORK => {
            let (w, tail) = rec.pod_tail::<p::WorkRec>()?;
            let mut n = Nested::new(tail);
            let (target, reference, lifetime_s) = match w.op {
                p::WORK_OPEN => {
                    let target = n.bounded(t::WK_TARGET, 512)?;
                    // Required run lifetime (1..=RUN_LIFETIME_MAX_S).
                    let lifetime = n.one(t::WK_LIFETIME)?.ok_or(RecErr::Size)?;
                    let life = Rec {
                        tag: t::WK_LIFETIME,
                        body: lifetime,
                    }
                    .pod::<U32Rec>()?;
                    check(life._r == 0 && run_lifetime_ok(life.value))?;
                    (Some(target), None, Some(life.value))
                }
                p::WORK_FIND | p::WORK_SETTLE => {
                    (None, Some(n.bounded(t::WK_REF, p::WK_REF_MAX)?), None)
                }
                _ => return Err(RecErr::Size),
            };
            n.done()?;
            PlaneOut::Work {
                check: w.check,
                op: w.op,
                target,
                reference,
                lifetime_s,
            }
        }
        tag => return Err(RecErr::Unknown(tag)),
    })
}

pub const MAX_PROJECT_VALUE: usize = 1024;
pub const MAX_CONTENT: usize = 4 * 1024 * 1024;

/// Returns whether a rewritten request document fits `MAX_CONTENT` (for `CONTENT`) or `answer_limit` (`CONVERSATION`).
pub const fn rewrite_fits(content: bool, answer_limit: usize, len: usize) -> bool {
    len <= if content { MAX_CONTENT } else { answer_limit }
}

/// Validates and decodes a `PROJECT_FIELD` record against declared `D_PROJECT_KEY` names (at most once per key).
pub fn project_field<'o>(
    rec: &Rec<'o>,
    declaration: Declaration<'_>,
    s: &mut Seen,
    notes: &mut dyn Notes,
) -> Result<PlaneOut<'o>, FaultReason> {
    let (key, value) = rec.pair().map_err(fault)?;
    let bit = declaration
        .project_key_index(key)
        .filter(|_| value.len() <= MAX_PROJECT_VALUE)
        .and_then(|index| u32::try_from(index).ok())
        .and_then(|index| 1u64.checked_shl(index))
        .ok_or_else(|| fault(RecErr::Size))?;
    if s.fields & bit != 0 {
        return Err(over_cap(declaration, "fields", rec, false, notes));
    }
    s.fields |= bit;
    Ok(PlaneOut::ProjectField(key, utf8(value).map_err(fault)?))
}

pub fn fact_key(rec: &Rec<'_>) -> Result<u32, RecErr> {
    Ok(rec.pod_tail::<FactTextRec>()?.0.key)
}

/// Validates `<declared-want-key>=<decimal u64>` text for `W_NEEDS`.
fn validate_need_text(text: &str, declaration: Declaration<'_>) -> Result<(), RecErr> {
    let (name, least) = text.split_once('=').ok_or(RecErr::Size)?;
    check(
        declaration.is_want_key(name)
            && !least.is_empty()
            && least.bytes().all(|b| b.is_ascii_digit())
            && least.parse::<u64>().is_ok(),
    )
}

/// Validates a `W_NEEDS` record (`<declared-want-key>=<decimal u64>`).
pub fn need<'o>(rec: &Rec<'o>, declaration: Declaration<'_>) -> Result<PlaneOut<'o>, RecErr> {
    check(rec.tag == g::FACT_TEXT)?;
    let (f, text) = rec.pod_tail::<FactTextRec>()?;
    check(f._r == 0)?;
    let text = utf8(text)?;
    validate_need_text(text, declaration)?;
    Ok(PlaneOut::Want(f.key, FactRef::Text(text)))
}

/// Validates a `CONTENT` document against the plane's declared `D_CONTENT_TYPE`.
pub fn content<'o>(rec: &Rec<'o>, declaration: Declaration<'o>) -> Result<PlaneOut<'o>, RecErr> {
    let content_type = declaration
        .content_type()
        .ok_or(RecErr::Unknown(t::CONTENT))?;
    check(rec.body.len() <= MAX_CONTENT)?;
    Ok(PlaneOut::Content {
        content_type,
        bytes: rec.body,
    })
}

/// Validates an `OUTPUT` document against the plane's declared `D_OUTPUT_CONTENT_TYPE`.
pub fn output<'o>(rec: &Rec<'o>, declaration: Declaration<'o>) -> Result<PlaneOut<'o>, RecErr> {
    let content_type = declaration
        .output_content_type()
        .ok_or(RecErr::Unknown(t::OUTPUT))?;
    check(rec.body.len() <= MAX_CONTENT)?;
    Ok(PlaneOut::Output {
        content_type,
        bytes: rec.body,
    })
}

/// Validates an empty `OUTPUT_UNREAD` marker (requires a declared `D_OUTPUT_CONTENT_TYPE`).
pub fn output_unread<'o>(
    rec: &Rec<'o>,
    declaration: Declaration<'o>,
) -> Result<PlaneOut<'o>, RecErr> {
    declaration
        .output_content_type()
        .ok_or(RecErr::Unknown(t::OUTPUT_UNREAD))?;
    check(rec.body.is_empty())?;
    Ok(PlaneOut::OutputUnread)
}

/// Returns whether `carrier` is a valid plane-selectable carrier (`CARRIER_DEFAULT` or `CARRIER_DATAGRAM`).
pub fn plane_carrier(carrier: u32) -> bool {
    carrier == p::CARRIER_DEFAULT || carrier == p::CARRIER_DATAGRAM
}

pub fn fact(key: u32, v: FactRef<'_>) -> PlaneOut<'_> {
    if is_want(key) {
        PlaneOut::Want(key, v)
    } else {
        PlaneOut::Fact(key, v)
    }
}

/// Validates an `admin` answer according to `op`.
pub fn admin_answer(
    op: u32,
    declaration: Declaration<'_>,
    recs: Records<'_>,
    notes: &mut dyn Notes,
) -> Result<(), FaultReason> {
    if op == p::ADMIN_TICK {
        return walk(Call::Tick, false, declaration, recs, notes, &mut |_| {});
    }
    for rec in recs {
        let rec = rec.map_err(fault)?;
        let any = op == p::ADMIN_CARRIER_END && rec.tag != g::METRIC;
        if any || rec.tag == t::EMIT || rec.tag == t::PUSH {
            return Err(misplaced(rec.tag));
        }
    }
    Ok(())
}
