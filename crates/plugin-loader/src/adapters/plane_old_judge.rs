// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PERF-ANSWER-ONE-WALK, binding condition 1: the OLD three-walk judge of a plane answer, kept compiled in the
//! test build as the reference the one-walk judge is proven against (`plane_answer_differential_tests.rs`). Delete
//! it, and that test, together, only when the review says so.
//!
//! Walk 1 is the envelope (`Answer::parse` / `parse_opener`, whose per-record rule
//! `busbar_plugin_abi::host_side::answer::tests::top_level_is_the_old_per_record_rule_for_every_tag` pins to the
//! old one for every tag); walks 2 and 3 are `decode_recording` and `walk` exactly as they stood on origin/dev
//! 0e1670de4a, copied verbatim but for one thing: the metric recorder is a hook (`record`), not
//! `Option<&InstanceMetrics>`, so the test sees what the old judge recorded. The record decoders they call (`place`,
//! `item`, `need`, ...) are the adapter's own, unchanged by the change under test.

use super::*;

/// The old host judgement of one plane answer: the whole envelope first (charged), then, for an OK answer, a
/// validating decode into a null sink, then the same decode into `sink` and `record`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn judge(
    status: Status,
    bytes: &[u8],
    opener: bool,
    call: Call,
    declaration: Declaration<'_>,
    exchange: Option<u32>,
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
    decode_recording(
        call,
        false,
        declaration,
        None,
        exchange,
        answer.records(),
        sink,
        record,
    )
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
        None,
        None,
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
    selected: Option<SelectedResource<'_>>,
    exchange: Option<u32>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), FaultReason> {
    walk(
        call,
        demux,
        declaration,
        exchange,
        recs,
        &mut |_: PlaneOut<'_>| {},
        &mut |_| {},
    )?;
    if call == Call::Upstream
        && declaration.facts() & (p::FB_ATTEMPT_USAGE | p::FB_PREPARED_ESTIMATES) != 0
    {
        declaration
            .validate_preparation(selected, recs)
            .map_err(fault)?;
    }
    walk(call, demux, declaration, exchange, recs, sink, record)
}

fn walk(
    call: Call,
    demux: bool,
    declaration: Declaration<'_>,
    exchange: Option<u32>,
    recs: Records<'_>,
    sink: &mut dyn FnMut(PlaneOut<'_>),
    record: &mut dyn FnMut(MetricObsIn<'_>),
) -> Result<(), FaultReason> {
    let mut s = Seen {
        head: matches!(call, Call::Upstream | Call::Probe),
        ..Seen::default()
    };
    for rec in recs {
        let rec = rec.map_err(fault)?;
        if rec.tag == g::METRIC && call != Call::Channel {
            let observation = busbar_plugin_abi::host_side::answer::decode_metric(rec.body)
                .map_err(FaultReason::BadRecords)?;
            record(observation);
            continue;
        }
        if rec.tag == t::CHANNEL && !demux {
            return Err(FaultReason::UnknownTag(t::CHANNEL));
        }
        let feature = match rec.tag {
            t::SELECTED_RESOURCE => p::FB_ATTEMPT_USAGE | p::FB_PREPARED_ESTIMATES,
            t::PREPARED_ESTIMATES => p::FB_PREPARED_ESTIMATES,
            t::ATTEMPT_USAGE | t::ATTEMPT_USAGE_END => p::FB_ATTEMPT_USAGE,
            _ => 0,
        };
        if feature != 0 && declaration.facts() & feature == 0 {
            return Err(misplaced(rec.tag));
        }
        if matches!(rec.tag, t::ATTEMPT_USAGE | t::ATTEMPT_USAGE_END)
            && matches!(call, Call::Piece(_))
            && exchange != Some(0)
        {
            return Err(misplaced(rec.tag));
        }
        place(call, &mut s, &rec)?;
        let out = match rec.tag {
            t::PROJECT_FIELD => project_field(&rec, declaration).map_err(fault)?,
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
        if let PlaneOut::AttemptUsage(usage) = &out {
            if !declaration.is_attempt_class(usage.class) {
                return Err(misplaced(rec.tag));
            }
        }
        sink(out);
    }
    // A raised need rides only an attempt answer that continues the walk: another member may serve the request.
    if s.raised && !s.continues_walk {
        return Err(misplaced(g::FACT_TEXT));
    }
    let late = s.forward && (s.intent || s.client);
    if late
        || (s.expect && !s.forward)
        || (s.no_client && s.client)
        || (s.decline && (s.up || s.selected || s.prepared))
    {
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
    if call == Call::Render && s.render != 4 {
        return Err(misplaced(t::END));
    }
    if call == Call::Channel && !s.channel {
        return Err(misplaced(t::CHANNEL));
    }
    Ok(())
}
