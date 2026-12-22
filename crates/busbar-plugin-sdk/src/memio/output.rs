// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The output state of one session's streams: the part of the output design every hyper image shares, so an
//! image is the calls below and nothing else. It is the [`Shape`] `MemIo::flush` asks, it decides every end
//! mark (rules L2 to L6), and it queues the end marks the image must state itself.
//!
//! WHAT AN IMAGE CALLS, AND WHEN:
//!
//! | The image's moment | Call |
//! |---|---|
//! | it announces a stream to the engine (STREAM_HEAD or STREAM_OPENED is written) | [`Output::open`] then [`Output::told`] (a dial: both at once) |
//! | it hands a message for the stream to hyper | [`Output::handed`] |
//! | HTTP/2 dial: it hands a request to hyper, in order | [`Output::submit`]; hyper's `Labels::request(wire)` -> [`Output::assigned`] |
//! | the engine's BODY piece | [`Output::given`] |
//! | the engine's END piece (or REFUSE) | [`Output::engine_end`] |
//! | the engine's RESET piece | [`Output::engine_reset`] |
//! | hyper's `Labels::end` for a label | [`Output::finished`] (before passing the label on to `MemLabels`) |
//! | hyper drops the stream's outbound body unfinished | [`Output::dropped`], and when it answers a label, `MemLabels::end(label, Ended::Failed(0))` |
//! | the engine's CLOSE piece | [`Output::fail_open`] |
//! | every answer | `MemIo::flush(out, &mut output)`, then [`Output::drain_ends`] |
//!
//! A stream leaves the table when its end mark is written; a label that names no stream in the table (never
//! announced, or ended) leaves as the connection's: stream 0, control.

use std::collections::HashMap;

use crate::memio::labels::{Ended, Shape};
use crate::memio::records::{
    END_FAILED, END_FLUSH, END_NO_BODY, END_SHUTDOWN, RecordPut, WIRE_CONTROL, WIRE_PAYLOAD,
    WireEnd,
};

#[derive(Default)]
struct Wire {
    /// The engine knows the stream: a record may name it (rule L2).
    told: bool,
    /// A message for it is with hyper: bytes may be labelled with it.
    handed: bool,
    /// The engine's END or REFUSE piece arrived: a successful end may be stated (rule L5).
    engine_ended: bool,
    /// The message is a refusal: its text is not a body the engine gave (rule L6).
    refusal: bool,
    body_given: u64,
    payload_out: u64,
    /// Hyper ended the message before the stream could be ended on the wire: the end waits here.
    waiting: Option<Ended>,
    /// Hyper stated an end for the message (it is queued or out).
    finished: bool,
    /// The engine's RESET came after hyper finished the message: its end, still to come, is a failed one.
    reset: bool,
}

impl Wire {
    fn verdict(&self, how: Ended) -> (u32, u32) {
        let ok = match how {
            Ended::Failed(code) => return (END_FAILED, code),
            Ended::Shutdown => END_SHUTDOWN,
            Ended::Flush => END_FLUSH,
        };
        if self.refusal || self.payload_out == self.body_given {
            (ok, 0)
        } else if self.payload_out == 0 {
            (ok, END_NO_BODY)
        } else {
            (END_FAILED, 0)
        }
    }
}

/// The output state of one session.
#[derive(Default)]
pub struct Output {
    streams: HashMap<u64, Wire>,
    /// HTTP/2 dial: labels are wire stream numbers, not the numbers the engine knows.
    translate: bool,
    submitted: std::collections::VecDeque<u64>,
    wires: Vec<(u32, u64)>,
    /// End marks to write in the next answer.
    ends: Vec<WireEnd>,
}

impl Output {
    /// For a session whose labels are the stream numbers the engine knows (HTTP/1, an accepted HTTP/2 conn).
    pub fn new() -> Self {
        Self::default()
    }

    /// For an HTTP/2 dial: hyper labels by wire stream.
    pub fn translating() -> Self {
        Output {
            translate: true,
            ..Self::default()
        }
    }

    /// A stream exists (not yet known to the engine).
    pub fn open(&mut self, stream: u64) {
        self.streams.entry(stream).or_default();
    }

    /// The engine now knows `stream`. A message hyper already gave up on ends here.
    pub fn told(&mut self, stream: u64) {
        let Some(w) = self.streams.get_mut(&stream) else {
            return;
        };
        w.told = true;
        if let Some(Ended::Failed(code)) = w.waiting {
            self.close(stream, END_FAILED, code);
        }
    }

    /// A message for `stream` is with hyper.
    pub fn handed(&mut self, stream: u64) {
        if let Some(w) = self.streams.get_mut(&stream) {
            w.handed = true;
        }
    }

    /// HTTP/2 dial: `stream`'s request is the next handed to hyper.
    pub fn submit(&mut self, stream: u64) {
        self.submitted.push_back(stream);
    }

    /// HTTP/2 dial (`Labels::request`): the oldest submitted request got `wire`, or no stream at all.
    pub fn assigned(&mut self, wire: Option<u32>) {
        let Some(stream) = self.submitted.pop_front() else {
            return;
        };
        if let Some(wire) = wire
            && let Some(state) = self.streams.get_mut(&stream)
        {
            self.wires.push((wire, stream));
            state.handed = true;
        }
    }

    /// An accepted HTTP/2 conn whose image numbers streams itself: `stream` is wire stream `wire`.
    pub fn bind(&mut self, wire: u32, stream: u64) {
        self.wires.push((wire, stream));
    }

    /// The engine gave `len` body bytes for `stream`.
    pub fn given(&mut self, stream: u64, len: usize) {
        if let Some(w) = self.streams.get_mut(&stream) {
            w.body_given = w.body_given.saturating_add(len as u64);
        }
    }

    /// The engine's END piece (`refusal`: its REFUSE piece). An end hyper reached first is stated now.
    pub fn engine_end(&mut self, stream: u64, refusal: bool) {
        let Some(w) = self.streams.get_mut(&stream) else {
            return;
        };
        w.engine_ended = true;
        w.refusal |= refusal;
        if let Some(how) = w.waiting.filter(|_| w.told) {
            let (how, arg) = w.verdict(how);
            self.close(stream, how, arg);
        }
    }

    /// The engine's RESET piece. A message that never reached hyper, or whose end already waits here, fails now;
    /// one hyper finished but has not written out fails at its end mark, and one hyper is still writing fails
    /// when hyper gives it up (its body is dropped, or RST_STREAM).
    pub fn engine_reset(&mut self, stream: u64) {
        if let Some(w) = self.streams.get_mut(&stream)
            && w.handed
            && w.waiting.is_none()
        {
            w.reset = w.finished;
        } else {
            self.close(stream, END_FAILED, 0);
        }
    }

    /// A dialled exchange ended without its request ever getting a stream on the wire.
    pub fn unsent(&mut self, stream: u64) {
        if self.streams.get(&stream).is_some_and(|w| !w.handed) {
            self.close(stream, END_FAILED, 0);
        }
    }

    /// Hyper stated an end under `label` (call from `Labels::end`, before passing it on).
    pub fn finished(&mut self, label: u64) {
        let stream = self.named(label);
        if let Some(w) = self.streams.get_mut(&stream) {
            w.finished = true;
        }
    }

    /// Hyper dropped `stream`'s outbound body. `Some(label)`: the message was cut (hyper had stated no end
    /// for it); the caller states `MemLabels::end(label, Ended::Failed(0))` so the stream's end mark follows
    /// every byte of it already encoded. `None`: it had finished, or nothing was ever labelled for it.
    pub fn dropped(&mut self, stream: u64) -> Option<u64> {
        let w = self.streams.get_mut(&stream)?;
        if w.finished {
            return None;
        }
        w.finished = true;
        if !self.translate {
            return Some(stream);
        }
        self.wires
            .iter()
            .find(|(_, id)| *id == stream)
            .map(|(wire, _)| u64::from(*wire))
    }

    /// The engine ends the session: every stream still open ends failed.
    pub fn fail_open(&mut self) {
        let open: Vec<u64> = self.streams.keys().copied().collect();
        for stream in open {
            self.close(stream, END_FAILED, 0);
        }
    }

    /// Writes the end marks this session states itself. `false`: the answer is full; call again.
    pub fn drain_ends<W: RecordPut>(&mut self, out: &mut W) -> bool {
        while let Some(end) = self.ends.pop() {
            if end.put(out).is_err() {
                self.ends.push(end);
                return false;
            }
        }
        true
    }

    /// Streams whose output has not ended.
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    /// Ends `stream`. One the engine was never told of leaves no end mark: no record may name it (rule L2).
    fn close(&mut self, stream: u64, how: u32, arg: u32) {
        if let Some(w) = self.streams.remove(&stream) {
            self.wires.retain(|(_, id)| *id != stream);
            if w.told {
                self.ends.push(WireEnd { stream, how, arg });
            }
        }
    }

    fn named(&self, label: u64) -> u64 {
        if !self.translate || label == 0 {
            return label;
        }
        self.wires
            .iter()
            .find(|(wire, _)| u64::from(*wire) == label)
            .map_or(0, |(_, id)| *id)
    }
}

impl Shape for Output {
    fn label(&self, stream: u64, class: u32) -> (u64, u32) {
        let id = self.named(stream);
        let Some(w) = self.streams.get(&id).filter(|w| w.told) else {
            return (0, WIRE_CONTROL);
        };
        if class == WIRE_PAYLOAD && !w.refusal {
            (id, WIRE_PAYLOAD)
        } else {
            (id, WIRE_CONTROL)
        }
    }

    fn wrote(&mut self, stream: u64, class: u32, len: usize) {
        let id = self.named(stream);
        if let Some(w) = self.streams.get_mut(&id).filter(|w| w.told)
            && class == WIRE_PAYLOAD
            && !w.refusal
        {
            w.payload_out = w.payload_out.saturating_add(len as u64);
        }
    }

    fn sealed(&self, stream: u64, _slot: u32, _offset: u32, _len: u32) -> Option<u64> {
        let id = self.named(stream);
        self.streams.get(&id).is_some_and(|w| w.told).then_some(id)
    }

    fn end(&mut self, stream: u64, how: Ended) -> Option<(u64, u32, u32)> {
        let id = self.named(stream);
        let w = self.streams.get_mut(&id)?;
        let how = if w.reset { Ended::Failed(0) } else { how };
        if !w.told || (!matches!(how, Ended::Failed(_)) && !w.engine_ended) {
            w.waiting = Some(how);
            return None;
        }
        let (how, arg) = w.verdict(how);
        self.streams.remove(&id);
        self.wires.retain(|(_, s)| *s != id);
        Some((id, how, arg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memio::records::{Answer, Buf, Rec};

    fn ends(out: &mut Output) -> Vec<(u64, u32, u32)> {
        let mut buf = Buf::default();
        assert!(out.drain_ends(&mut buf));
        Answer::new(&buf.0)
            .map(|rec| match rec {
                Ok(Rec::End(e)) => (e.stream, e.how, e.arg),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn an_end_hyper_reaches_before_the_engines_end_waits_for_it() {
        let mut out = Output::new();
        out.open(1);
        out.told(1);
        out.handed(1);
        out.given(1, 2);
        assert_eq!(out.label(1, WIRE_PAYLOAD), (1, WIRE_PAYLOAD));
        out.wrote(1, WIRE_PAYLOAD, 2);
        assert_eq!(out.end(1, Ended::Flush), None);
        assert!(ends(&mut out).is_empty());
        out.engine_end(1, false);
        assert_eq!(ends(&mut out), [(1, END_FLUSH, 0)]);
        // After its end no record names the stream: a late run is the connection's.
        assert_eq!(out.label(1, WIRE_PAYLOAD), (0, WIRE_CONTROL));
    }

    #[test]
    fn a_body_the_protocol_does_not_carry_ends_no_body_and_a_cut_one_ends_failed() {
        let mut out = Output::new();
        for stream in [1, 2] {
            out.open(stream);
            out.told(stream);
            out.handed(stream);
            out.given(stream, 5);
            out.engine_end(stream, false);
        }
        assert_eq!(out.end(1, Ended::Flush), Some((1, END_FLUSH, END_NO_BODY)));
        out.wrote(2, WIRE_PAYLOAD, 3);
        assert_eq!(out.end(2, Ended::Flush), Some((2, END_FAILED, 0)));
    }

    #[test]
    fn a_reset_before_anything_reached_hyper_fails_at_once_and_only_once() {
        let mut out = Output::new();
        out.open(1);
        out.told(1);
        out.engine_reset(1);
        out.engine_reset(1);
        assert_eq!(ends(&mut out), [(1, END_FAILED, 0)]);
        assert_eq!(out.open_streams(), 0);
    }

    /// A RESET after hyper finished the message, before its last byte is out: the end mark still says failed.
    #[test]
    fn fix1_a_reset_after_hyper_finished_ends_failed() {
        let mut out = Output::new();
        out.open(1);
        out.told(1);
        out.handed(1);
        out.given(1, 2);
        out.wrote(1, WIRE_PAYLOAD, 2);
        out.finished(1);
        out.engine_reset(1);
        assert_eq!(out.end(1, Ended::Flush), Some((1, END_FAILED, 0)));
        assert_eq!(out.open_streams(), 0);
    }

    /// A stream the engine was never told of leaves no end mark; one it knows still ends failed.
    #[test]
    fn fix1_an_untold_stream_leaves_no_end_mark() {
        let mut out = Output::new();
        out.open(1);
        out.open(2);
        out.told(2);
        out.fail_open();
        assert_eq!(ends(&mut out), [(2, END_FAILED, 0)]);
        assert_eq!(out.open_streams(), 0);
    }

    #[test]
    fn a_late_assignment_consumes_the_closed_streams_queue_position() {
        let mut out = Output::translating();
        for stream in [1, 2] {
            out.open(stream);
            out.told(stream);
            out.submit(stream);
        }
        out.engine_reset(1);
        out.assigned(Some(5));
        out.assigned(Some(7));
        assert_eq!(out.wires, [(7, 2)]);
        assert_eq!(out.label(7, WIRE_CONTROL), (2, WIRE_CONTROL));
    }

    #[test]
    fn a_dial_names_streams_by_the_wire_stream_hyper_assigned() {
        let mut out = Output::translating();
        out.open(1);
        out.told(1);
        out.submit(1);
        out.assigned(Some(5));
        assert_eq!(out.label(5, WIRE_CONTROL), (1, WIRE_CONTROL));
        assert_eq!(out.label(7, WIRE_CONTROL), (0, WIRE_CONTROL));
        assert_eq!(out.dropped(1), Some(5));
        assert_eq!(out.end(5, Ended::Failed(0)), Some((1, END_FAILED, 0)));
    }
}
