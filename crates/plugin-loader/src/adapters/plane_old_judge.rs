// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PERF-ANSWER-ONE-WALK, binding condition 1: the OLD three-walk judge of a plane answer, kept compiled in the
//! test build as the reference the one-walk judge is proven against (`plane_answer_differential_tests.rs`). Delete
//! it, and that test, together, only when the review says so.
//!
//! Walk 1 is the envelope (`Answer::parse` / `parse_opener`, whose per-record rule
//! `busbar_plugin_sdk::host_side::answer::tests::top_level_is_the_old_per_record_rule_for_every_tag` pins to the
//! old one for every tag); walks 2 and 3 are `decode_recording` and `walk` exactly as they stood on origin/dev
//! 0e1670de4a, copied verbatim but for two things: the metric recorder is a hook (`record`), not
//! `Option<&InstanceMetrics>`, so the test sees what the old judge recorded; and the walk states, with its own
//! counts, the rules across records that today's interface holds and placement no longer carries in `Seen` (the
//! MET-05 projection caps: one document, a CONTENT within MAX_CONTENT, each projection fact once; and one
//! WORK_OPEN beside a FORWARD). The record decoders they call (`place`, `item`, `need`, ...) are the adapter's
//! own, unchanged by the change under test.

use super::*;
use busbar_plugin_sdk::host_side::codec::plane::answer::{
    content, output, output_unread, PROJECTION_FACTS,
};

/// The old host judgement of one plane answer: the whole envelope first (charged), then, for an OK answer, a
/// validating decode into a null sink, then the same decode into `sink` and `record`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn judge(
    status: Status,
    bytes: &[u8],
    opener: bool,
    call: Call,
    declaration: Declaration<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), Judged> {
    let answer = if opener {
        Answer::parse_opener(status, bytes)
    } else {
        Answer::parse(status, bytes)
    }
    .map_err(Judged::Envelope)?;
    if !answer.is_ok() {
        return Ok(());
    }
    decode_recording(call, false, declaration, answer.records(), sink, record)
        .map_err(Judged::Decode)
}

/// The old `PlaneAdapter::finish` (origin/dev 0e1670de4a), over an answer the eager shim judged whole.
pub(crate) fn finish<N: Needs>(
    adapter: &PlaneAdapter<N>,
    call: Call,
    answer: &Answer<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
) -> Result<(), PortError> {
    adapter.failure(answer)?;
    let demux = adapter.proxy.instance().methods & p::M_DEMUX != 0;
    decode_recording(
        call,
        demux,
        adapter.declaration()?,
        answer.records(),
        sink,
        &mut |observation| adapter.record_metric(observation),
    )
    .map_err(|r| PortError::Call(CallError::Fault(r)))
}

#[allow(clippy::too_many_arguments)]
fn decode_recording(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), FaultReason> {
    walk(
        call,
        demux,
        declaration,
        recs,
        &mut |_: PlaneOut<'_>| {},
        &mut |_| {},
    )?;
    walk(call, demux, declaration, recs, sink, record)
}

fn walk(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), FaultReason> {
    let mut s = Seen {
        head: matches!(call, Call::Upstream | Call::Probe),
        ..Seen::default()
    };
    // The reference's own counts of the rules placement no longer states through `Seen`: the documents of the
    // answer (CONVERSATION and CONTENT together), the projection fact ids a `request` answer stated, and the
    // WORK_OPENs beside its FORWARD.
    let mut documents = 0usize;
    let mut projected: Vec<u32> = Vec::new();
    let mut work_opens = 0usize;
    for rec in recs {
        let rec = rec.map_err(fault)?;
        if rec.tag == g::METRIC && call != Call::Channel {
            let observation = busbar_plugin_sdk::host_side::answer::decode_metric(rec.body)
                .map_err(FaultReason::BadRecords)?;
            record(observation);
            continue;
        }
        if rec.tag == t::CHANNEL && !demux {
            return Err(FaultReason::UnknownTag(t::CHANNEL));
        }
        if rt::RECORDS.contains(&rec.tag) {
            return Err(misplaced(rec.tag));
        }
        place(call, &mut s, &rec)?;
        // MET-05: one document per answer, a CONTENT of at most MAX_CONTENT bytes (the size outranks the repeat),
        // and each projection fact id of a `request` answer once.
        match rec.tag {
            g::CONVERSATION | t::CONTENT => {
                documents += 1;
                if rec.tag == t::CONTENT && rec.body.len() > MAX_CONTENT {
                    return Err(FaultReason::BadRecords(RecErr::Size));
                }
                if documents > 1 {
                    return Err(misplaced(rec.tag));
                }
            }
            g::FACT | g::FACT_TEXT if call == Call::Request => {
                let key = fact_key(&rec).map_err(fault)?;
                if PROJECTION_FACTS.contains(&key) {
                    if projected.contains(&key) {
                        return Err(misplaced(rec.tag));
                    }
                    projected.push(key);
                }
            }
            t::WORK if rec.pod_tail::<p::WorkRec>().map_err(fault)?.0.op == p::WORK_OPEN => {
                work_opens += 1;
            }
            _ => {}
        }
        let out = match rec.tag {
            t::PROJECT_FIELD => project_field(&rec, declaration, &mut s, &mut CoreNotes)?,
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
        sink(out);
    }
    // A raised need rides only an attempt answer that continues the walk: another member may serve the request.
    if s.raised && !s.continues_walk {
        return Err(misplaced(g::FACT_TEXT));
    }
    // One WORK_OPEN may ride the FORWARD; a second is an intent beside it.
    let late = s.forward && (s.intent || s.client || work_opens > 1);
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
    // F_ASK_PENDING (plane revision 4) as 1 says the answer's client output is an ask: with none it says nothing.
    if s.ask_pending_set && !s.client {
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
