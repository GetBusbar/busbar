// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane answer walk (IF §8.6, PERF-ANSWER-ONE-WALK): every record of an answer judged in one walk, placed by
//! the call that answered, read into a [`PlaneOut`] (the generic LEDGER rows among them), and handed on only once
//! the whole answer passed. Moved here from plugin-loader's plane adapter (one codec): the host reads the plane's
//! answer with the same code the sdk states it with. What is core's own (its metrics, its WARNs, its walk tally)
//! reaches the walk only through [`Notes`].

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

/// The bits a MSG / EX_MSG / UP_MSG flags word may state.
pub const MSG_BITS: u32 = p::MSG_TEXT | p::MSG_BINARY | p::MSG_FIN;

/// What the host notes while it walks a plane answer: its own counters and diagnostics, never a decision.
pub trait Notes {
    /// One walk of an answer began (PERF-ANSWER-ONE-WALK: at most two per answer).
    fn walked(&mut self);
    /// A record passed a projection cap (`part`); `over`: it was past the size cap, not stated again.
    fn over_cap(
        &mut self,
        declaration: Declaration<'_>,
        part: &'static str,
        rec: &Rec<'_>,
        over: bool,
    );
}

/// No notes: a walk nobody counts (tests, offline checks).
pub struct Silent;

impl Notes for Silent {
    fn walked(&mut self) {}
    fn over_cap(&mut self, _: Declaration<'_>, _: &'static str, _: &Rec<'_>, _: bool) {}
}

/// Which call answered. It decides what the answer may hold (§8.6). `Piece` carries `from`.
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
    /// admin(ADMIN_TICK): PUSH* and EMIT* only.
    Tick,
}

/// What one answer held so far, for the rules that look across records.
#[derive(Default)]
pub struct Seen {
    pub forward: bool,
    /// A RENDEZVOUS RV_ACCEPT stood in a `request` or `piece(FROM_CORE)` answer: the W_* wants of the walk the
    /// session will forward after its answer may follow it (MEDIA-ANSWER-FIRST, INTERFACE-MOVE row 25).
    pub accepted: bool,
    /// More than one RV_ACCEPT stood in this answer: wants beside them state no one walk.
    pub accepted_twice: bool,
    /// A want followed the accept: the walk is stated, and no accept may follow it.
    pub accept_stated: bool,
    /// The W_* keys stated beside the accept, one bit each (`key & 0x1F`; W_NEEDS repeats): each once.
    pub accept_keys: u32,
    /// The W_NEEDS stated beside the accept: at most [`ACCEPT_NEEDS_MAX`].
    pub accept_needs: usize,
    pub intent: bool,
    pub client: bool,
    /// ATTEMPT with RETRY, HARD or DECLINE: no to-client record and (DECLINE) no upstream record.
    pub no_client: bool,
    pub decline: bool,
    pub up: bool,
    /// The upstream head records may follow (UP_NEW in this answer, or `upstream`/`probe`).
    pub head: bool,
    pub trailers: bool,
    /// Render grammar: 0 = before RESPOND, 1 = head, 2 = after BODY, 3 = trailers, 4 = after END.
    pub render: u8,
    pub demux: bool,
    pub resource_echo: bool,
    /// UP_OPEN was stated (at most once, in the `upstream` answer on exchange 0).
    pub open_body: bool,
    /// Current upstream exchange selected by UP_NEW (defaults to 0).
    pub up_exchange: u32,
    /// OUTPUT stated (once per answer, with its client records or the to-client END).
    pub output: bool,
    /// OUTPUT_UNREAD stated (once per answer, with its client records).
    pub unread: bool,
    /// LEDGER_UNREAD stated (once per answer; the generic successor of the plane's USAGE_UNREAD).
    pub usage_unread: bool,
    /// RUN_USAGE stated (once per answer, INTERFACE-MOVE row 2).
    pub run_usage: bool,
    pub channel: bool,
    /// The record before this one opened an upstream exchange (UP_CARRIER, UP_NEW) on CARRIER_DEFAULT: the one
    /// place its T_PROTOCOL may stand.
    pub protocol_slot: bool,
    /// The record before this one was an H_PATH of the origin-relative form (`plane::origin_path_ok`): the one
    /// place its UP_ORIGIN_PATH may stand (plane revision 2, the UP_ORIGIN_PATH ruling).
    pub origin_slot: bool,
    /// W_PROVIDER was stated after the FORWARD (at most once, plane revision 3).
    pub provider: bool,
    /// The answering image was built below W_PROVIDER's revision (its declaration's `Additions::revision`):
    /// it cannot state the want (row 24 C), so one stated is a plane fault.
    pub provider_unknown: bool,
    /// F_MEMBER_REFUSAL was stated (at most once, plane revision 4).
    pub member_refusal: bool,
    /// The answering image was built below F_MEMBER_REFUSAL's revision: one stated is a plane fault.
    pub member_refusal_unknown: bool,
    /// F_ASK_PENDING was stated (at most once, plane revision 4); `ask_pending_set`: as 1.
    pub ask_pending: bool,
    pub ask_pending_set: bool,
    /// The answering image was built below F_ASK_PENDING's revision: one stated is a plane fault.
    pub ask_pending_unknown: bool,
    /// A W_NEEDS with no FORWARD before it: the raised need of a `piece(FROM_UPSTREAM)` answer.
    pub raised: bool,
    /// An ATTEMPT whose verdict continues the walk (ATT_RETRY or ATT_HARD, any class): the failure a raised
    /// need may ride.
    pub continues_walk: bool,
    /// A document stated: a CONVERSATION or a CONTENT, ONE per answer in total.
    pub document: bool,
    /// The PROJECT_FIELD keys stated, one bit per declared key (its index in D_PROJECT_KEY*), each once.
    pub fields: u64,
    /// The projection fact ids stated (PJ_MEMBER..=PJ_TEXT_COMPLETE), one bit each, each once.
    pub projected: u32,
    /// DATA-PUSH-HELD-TARGET: a held PUSH was stated (at most one per answer).
    pub held_push: bool,
    /// The WORK_OPENs stated: the session's FORWARD may carry ONE (ruling XD-REC259 (a), c1).
    pub work_opens: u8,
}

/// The most D_PROJECT_KEY items a plane declares (judged at describe, so at check): the PROJECT_FIELD
/// keys of one answer are one bit each in [`Seen::fields`], and their values total at most this many
/// times [`MAX_PROJECT_VALUE`].
pub const MAX_PROJECT_KEYS: usize = 64;
const _: () = assert!(MAX_PROJECT_KEYS <= u64::BITS as usize);

/// The projection fact ids a `request` answer states at most once each.
pub const PROJECTION_FACTS: core::ops::RangeInclusive<u32> =
    crate::fail::fact::PJ_MEMBER..=crate::fail::fact::PJ_TEXT_COMPLETE;
const _: () = assert!(crate::fail::fact::PJ_TEXT_COMPLETE - crate::fail::fact::PJ_MEMBER < 32);

/// The host's caps on what one answer projects: ONE document in total (a CONVERSATION or a CONTENT, never
/// both, each at most once; a CONVERSATION's size is held only by the whole-answer limit, the request body
/// limit: a whole conversation may pass 4 MiB), a CONTENT of at most 4 MiB, each projection fact id at most
/// once (the PROJECT_FIELD keys are held once each by [`project_field`]). Past one it is a plane fault
/// ([`over_cap`]). The projection facts are `request` answer vocabulary (RQ_PROJECT); the documents only
/// stand there (placement).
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

/// A record past a projection cap: the host notes it (`Notes::over_cap`: a metric and a rate-limited WARN naming
/// the instance, the tag and its size, never a byte of it). The answer is a plane fault, handed to nobody.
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

/// The items an answer may hold back on the stack while its one walk judges it (PERF-ANSWER-ONE-WALK). A longer
/// answer is judged by the same walk, then decoded again into the sink (two walks, never three).
pub const HELD: usize = 32;

/// The answer judged whole in ONE walk of its records, its items held back on the stack, borrowing the answer;
/// only a whole answer's items reach the sink and its METRICs the recorder, in answer order (whole or nothing).
/// An answer of more than [`HELD`] items is decoded again once it passed.
#[allow(clippy::too_many_arguments)]
pub fn decode_recording(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
    notes: &mut dyn Notes,
) -> Result<(), FaultReason> {
    let mut held: [Option<Held<'_>>; HELD] = [const { None }; HELD];
    let mut items = 0usize;
    notes.walked();
    walk(call, demux, declaration, recs, notes, &mut |item| {
        if let Some(slot) = held.get_mut(items) {
            *slot = Some(item);
        }
        items += 1;
    })?;
    let mut hand = |item: Held<'_>| match item {
        Held::Out(out) => sink(out),
        Held::Metric(observation) => record(observation),
    };
    if items <= HELD {
        held.iter_mut().filter_map(Option::take).for_each(&mut hand);
        return Ok(());
    }
    notes.walked();
    walk(call, demux, declaration, recs, notes, &mut hand)
}

/// A retired interface word one refused answer stated: a retired record number. (A USAGE stating a retired
/// source was the other kind of word; SDK rc.2 retired USAGE itself, so its number is the word.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetiredWord {
    Tag(u16),
}

/// The first retired word `recs` states at its top level, if any: a record number on the plane kind's retired
/// list (the plane's money words USAGE, USAGE_UNREAD and EXPECT among them, SDK rc.2).
pub fn retired_word(recs: Records<'_>) -> Option<RetiredWord> {
    recs.filter_map(Result::ok).find_map(|rec| {
        p::RETIRED_TAGS
            .contains(&rec.tag)
            .then_some(RetiredWord::Tag(rec.tag))
    })
}

/// One walk of `recs`: every record is judged (the envelope's per-record rule, `top_level`, first) as it is read
/// and handed to `sink` only once judged; the rules across records are judged after the last. A refusal ends it.
pub fn walk<'o>(
    call: Call,
    demux: bool,
    declaration: Declaration<'o>,
    recs: Records<'o>,
    notes: &mut dyn Notes,
    sink: &mut dyn FnMut(Held<'o>),
) -> Result<(), FaultReason> {
    let mut s = Seen {
        head: matches!(call, Call::Upstream | Call::Probe),
        // Read once per answer from the image's Additions: placement judges W_PROVIDER by it.
        provider_unknown: declaration.additions().revision() < p::W_PROVIDER_SINCE,
        member_refusal_unknown: declaration.additions().revision() < p::F_MEMBER_REFUSAL_SINCE,
        ask_pending_unknown: declaration.additions().revision() < p::F_ASK_PENDING_SINCE,
        ..Seen::default()
    };
    for rec in recs {
        let rec = rec.map_err(fault)?;
        top_level(rec.tag)?;
        // An ADDED plane tag the answering image's revision does not know (its `Admitted::additions`, on the
        // declaration) is one it cannot state: FAULT UnknownTag, as a tag the kind never declared (row 24 C).
        if p::tag::ADDED_LIST.contains(&rec.tag) && !declaration.additions().knows(rec.tag) {
            return Err(FaultReason::UnknownTag(rec.tag));
        }
        if rec.tag == g::METRIC && call != Call::Channel {
            let observation = crate::host_side::answer::decode_metric(rec.body)
                .map_err(FaultReason::BadRecords)?;
            sink(Held::Metric(observation));
            continue;
        }
        if rec.tag == t::CHANNEL && !demux {
            return Err(FaultReason::UnknownTag(t::CHANNEL));
        }
        // The retired attempt words (REVIEW M9: their path is gone; no image may declare their facts) are misplaced
        // wherever they stand, as they were when no declaration admitted them.
        if rt::RECORDS.contains(&rec.tag) {
            return Err(misplaced(rec.tag));
        }
        place(call, &mut s, &rec)?;
        projection_caps(call, declaration, &mut s, &rec, notes)?;
        let out = match rec.tag {
            t::PROJECT_FIELD => project_field(&rec, declaration, &mut s, notes)?,
            t::CONTENT => content(&rec, declaration).map_err(fault)?,
            t::OUTPUT => output(&rec, declaration).map_err(fault)?,
            t::OUTPUT_UNREAD => output_unread(&rec, declaration).map_err(fault)?,
            g::FACT | g::FACT_TEXT if fact_key(&rec).map_err(fault)? == p::W_NEEDS => {
                need(&rec, declaration).map_err(fault)?
            }
            _ => item(&rec).map_err(fault)?,
        };
        if call == Call::Channel
            && matches!(&out, PlaneOut::Channel { carrier, .. } if *carrier != p::CARRIER_STDIO)
        {
            return Err(misplaced(rec.tag));
        }
        // A hold (CH_WATCH, plane revision 4) from an image built below it: one it cannot state.
        if matches!(&out, PlaneOut::Channel { flags, .. } if flags & p::CH_WATCH != 0)
            && declaration.additions().revision() < p::CH_WATCH_SINCE
        {
            return Err(misplaced(rec.tag));
        }
        sink(Held::Out(out));
    }
    // A raised need rides only an attempt answer that continues the walk: another member may serve the request.
    if s.raised && !s.continues_walk {
        return Err(misplaced(g::FACT_TEXT));
    }
    // The session's one FORWARD (a `request` or `piece(FROM_CORE)` answer) may carry ONE WORK_OPEN, held with the
    // writes and made at the one admission on that walk (ruling XD-REC259 (a), c1); a second is an intent beside
    // it. One after the response is the kernel's to refuse (it alone knows the response began).
    let opens_beside = s.work_opens > 1;
    let late = s.forward && (s.intent || s.client || opens_beside);
    if late || (s.no_client && s.client) || (s.decline && s.up) {
        return Err(misplaced(t::FORWARD));
    }
    if s.trailers && s.render != 4 {
        return Err(misplaced(t::TRAILERS));
    }
    // The output document states the facts of the client records it rides with (a streamed answer's
    // delta, or a whole answer with its END): an OUTPUT with neither is a fault.
    if s.output && !s.client {
        return Err(misplaced(t::OUTPUT));
    }
    if s.unread && !s.client {
        return Err(misplaced(t::OUTPUT_UNREAD));
    }
    // F_ASK_PENDING (plane revision 4) says the answer's client output is an ask: with none it says nothing.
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

/// The §8.6 placement rules for one record of a `call` answer.
pub fn place(call: Call, s: &mut Seen, rec: &Rec<'_>) -> Result<(), FaultReason> {
    let tag = rec.tag;
    let bad = Err(misplaced(tag));
    // T_PROTOCOL stands right after the UP_CARRIER or UP_NEW that opened its exchange on CARRIER_DEFAULT, once
    // (E01-NAMES: the carrier is then CARRIER_DEFAULT; the word, not a number, names the transport).
    let protocol_slot = core::mem::take(&mut s.protocol_slot);
    // UP_ORIGIN_PATH stands right after an H_PATH of the origin-relative form, once (plane revision 2).
    let origin_slot = core::mem::take(&mut s.origin_slot);
    if call == Call::Channel {
        match tag {
            t::CHANNEL if !core::mem::replace(&mut s.channel, true) => {}
            g::FACT | g::FACT_TEXT => {}
            _ => return bad,
        }
    }
    // After TRAILERS only the trailer PAIRs and END may come (§8.6, round 8).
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
        t::RESPOND | t::BODY | t::MSG | t::END | t::TRAILERS => flow,
        t::FORWARD => call == Call::Request || call == Call::Piece(p::FROM_CORE),
        t::UP_CARRIER => upstream,
        t::T_PROTOCOL => protocol_slot,
        t::UP_ORIGIN_PATH => origin_slot,
        t::RESOURCE_ECHO => {
            call == Call::Upstream && !core::mem::replace(&mut s.resource_echo, true)
        }
        g::H_METHOD | g::H_PATH | t::UP_SCOPE => s.head && (upstream || flow),
        g::PAIR => upstream || flow,
        t::UP_BODY | t::UP_MSG | t::UP_END | t::UP_NEW | t::EX_MSG | t::UP_CUT => upstream || flow,
        // The open body is stated once, in the `upstream` answer on exchange 0 (the kernel checks its session).
        t::UP_OPEN => {
            call == Call::Upstream
                && s.up_exchange == 0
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
        t::RESPOND | t::BODY | t::MSG => s.client = true,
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
        }
        t::UP_NEW => {
            let up_new = rec.pod::<p::UpNew>().map_err(fault)?;
            s.head = true;
            s.up = true;
            s.up_exchange = up_new.exchange;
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
        t::UP_BODY | t::UP_MSG | t::UP_END | t::UP_CUT | t::EX_MSG | t::UP_OPEN => s.up = true,
        t::UP_ORIGIN_PATH => s.up = true,
        t::LOOKUP | t::ENTITLE | t::JUDGE | t::TRUST => s.intent = true,
        t::RENDEZVOUS => {
            s.intent = true;
            if matches!(call, Call::Request | Call::Piece(p::FROM_CORE))
                && rec.pod_tail::<p::RendezvousRec>().map_err(fault)?.0.flags == p::RV_ACCEPT
            {
                // The wants after an accept are its walk alone (row 25): an accept after them states no one walk.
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
        t::ATTEMPT => {
            let a: p::AttemptRec = rec.pod_tail::<p::AttemptRec>().map_err(fault)?.0;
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
            // The ADDED want W_PROVIDER (plane revision 3) from an image built below it: one it cannot state.
            if key == p::W_PROVIDER && s.provider_unknown {
                return bad;
            }
            // F_MEMBER_REFUSAL (plane revision 4, H-OUTBOUND-AUTHZ): the member's challenge on a failing upstream reply,
            // as text within its bound, once, in a `piece(FROM_UPSTREAM)` answer, from an image that knows it.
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
            // F_ASK_PENDING (plane revision 4, owner ruling R6.15 (ii)): the client output of a `piece` answer (FROM_UPSTREAM, or
            // the FROM_CORE answer that writes a committed ask) is an ask (1) or is not (0, as absent); a number, once,
            // from an image that knows it.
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
                // A want follows FORWARD (§8.6 "FORWARD, then wants as FACT/FACT_TEXT"), or an RV_ACCEPT of a
                // `request` or `piece(FROM_CORE)` answer: the walk the session will forward after its answer
                // (row 25). The one want a `piece(FROM_UPSTREAM)` answer may state without either is W_NEEDS,
                // the raised need of a failure that continues the walk (checked once the whole answer is read).
                if !s.forward && !s.accepted {
                    if key != p::W_NEEDS || call != Call::Piece(p::FROM_UPSTREAM) {
                        return bad;
                    }
                    s.raised = true;
                } else if !s.forward {
                    // Beside the accept the walk is stated once (row 25, M1): beside one accept, each want once
                    // (W_NEEDS may repeat), never resolved to the first or the last.
                    if s.accepted_twice {
                        return bad;
                    }
                    s.accept_stated = true;
                    // Only the wants core reads, each in its shape (M2), and at most ACCEPT_NEEDS_MAX needs
                    // (each need's own shape is judged by `need`).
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
                    // One sticky key, within the bound (MC1, MC4).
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
                // W_PROVIDER (plane revision 3, W_PROVIDER ruling): the walk's one provider
                // constraint, stated after its FORWARD (beside an accept it is no want core reads, above), once,
                // as text: never resolved to the first or the last word.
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
        // SDK rc.2 (money ruling): the generic ledger, read by the sdk's one decoder of each record (the plane
        // walks its answer once, so it reads the records where they stand; `decode_ledger` is the other kinds').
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
            check(a.class <= p::FC_MEMBER_DOWN)?;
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
            // Round 12, LK_CHAIN: the chain key then 8 bytes of `after`; never with LK_PREFIX.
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
            // LK_RETAIN bounds a plain record, never a chain entry.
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
            // IF gap: §8.6 gives DELETE no pod; it is read as U32Rec(flags) + key, the shape of SignalRec.
            let (d, key) = rec.pod_tail::<U32Rec>()?;
            check(d.value & !p::LK_CALLER == 0 && d._r == 0 && !key.is_empty())?;
            PlaneOut::Delete {
                flags: d.value,
                key,
            }
        }
        t::PUSH if held_push(rec) => {
            // DATA-PUSH-HELD-TARGET: the held push names a target's reference and task (PUSH_REF) and a body,
            // and nothing else: no address, method or header is expressible.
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
        t::HANDLE => {
            // TEXT, 1..=128 bytes: the bound of the IF's other key texts (CHANNEL, SIGNAL keys).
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
            let (_, tail) = rec.pod_tail::<p::SightRec>()?;
            let mut n = Nested::new(tail);
            let party = n.text(t::TR_PARTY, 1)?.ok_or(RecErr::Size)?;
            let catalog = n.one(t::TR_CATALOG)?.map(digest).transpose()?;
            let items = n.rest();
            for item in items {
                let item = item?;
                check(item.tag == t::TR_ITEM)?;
                digest(item.pair()?.1)?;
            }
            PlaneOut::Sight {
                party,
                catalog,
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
            // The adapter only decodes; K8's session task checks class and flags (§8.6 round 16).
            let (j, dest) = rec.pod_tail::<p::JudgeRec>()?;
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
                    // INTERFACE-MOVE row 2: the run states its lifetime, 1..=30 days (BUSBAR-7116).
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

/// The most bytes one PROJECT_FIELD value holds (busbar-plugin-sdk plane `PROJECT_FIELD`: ≤ 1,024).
pub const MAX_PROJECT_VALUE: usize = 1024;

/// The most bytes one CONTENT document holds (busbar-plugin-sdk plane `CONTENT`: ≤ 4 MiB).
pub const MAX_CONTENT: usize = 4 * 1024 * 1024;

/// Whether a hook's REWRITE of `len` bytes fits the request document it replaces (MET-05): a CONTENT holds at
/// most [`MAX_CONTENT`]; a CONVERSATION at most what one answer of the plane holds (`answer_limit`, its
/// max_out, the whole-answer limit that holds a CONVERSATION in an answer). Which one is the plane's describe
/// (D_CONTENT_TYPE), fixed at open.
pub const fn rewrite_fits(content: bool, answer_limit: usize, len: usize) -> bool {
    len <= if content { MAX_CONTENT } else { answer_limit }
}

/// PROJECT_FIELD (1.6 growth): a name the plane declared (D_PROJECT_KEY) and its text value, each declared name
/// at most once per answer. A name it did not declare is a fault, never handed on; a name stated twice is over
/// the projection caps ([`over_cap`]). The names are held as bits against the declaration's key index: no copy.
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

/// The key of a FACT or FACT_TEXT record (both start with it).
pub fn fact_key(rec: &Rec<'_>) -> Result<u32, RecErr> {
    Ok(rec.pod_tail::<FactTextRec>()?.0.key)
}

/// W_NEEDS (1.6 growth): FACT_TEXT `<want-key>=<decimal u64>`, the want key one the plane declared
/// (D_WANT_KEY). Any other need, or a need stated as a number, is a fault, never handed on.
pub fn need<'o>(rec: &Rec<'o>, declaration: Declaration<'_>) -> Result<PlaneOut<'o>, RecErr> {
    check(rec.tag == g::FACT_TEXT)?;
    let (f, text) = rec.pod_tail::<FactTextRec>()?;
    check(f._r == 0)?;
    let text = utf8(text)?;
    let (name, least) = text.split_once('=').ok_or(RecErr::Size)?;
    check(
        declaration.is_want_key(name)
            && !least.is_empty()
            && least.bytes().all(|b| b.is_ascii_digit())
            && least.parse::<u64>().is_ok(),
    )?;
    Ok(PlaneOut::Want(f.key, FactRef::Text(text)))
}

/// CONTENT (1.6 growth): the plane's content document, of the type it declared (D_CONTENT_TYPE). A plane that
/// declared no content type states no CONTENT.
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

/// OUTPUT (OUTPUT-GATE): the plane's output document, of the type it declared (D_OUTPUT_CONTENT_TYPE). A plane
/// that declared no output type states no OUTPUT.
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

/// OUTPUT_UNREAD (OUTPUT-GATE): the answer hands the client content its OUTPUT does not state. Empty; only from a
/// plane that declared an output type (one that did not states no OUTPUT and none of this).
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

/// A carrier a plane may state in UP_CARRIER or UP_NEW (1.6.0): CARRIER_DEFAULT (its far-end protocol is the
/// T_PROTOCOL word) or the core datagram carrier. The retired numbers 1..=3 (core's own `core_carrier::*`) and
/// anything else are refused.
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

/// An `admin` answer judged by its op: ADMIN_TICK answers PUSH* and EMIT* only (the walk of [`Call::Tick`]);
/// ADMIN_CARRIER_END answers nothing (METRIC aside); EMIT and PUSH are BadRecords in any other admin answer
/// (§8.6). CATALOG and HYDRATE answers go to the host as they are.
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
