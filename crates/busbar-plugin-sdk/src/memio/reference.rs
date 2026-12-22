// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The reference implementation of the transport kind's output contract, written from the specification text
//! alone (interface revision E.2; delivery evidence E.3), for the boundary tests:
//!
//! * [`Checker`]: the HOST side. It is told what the engine did (announced, emitted) and reads each answer
//!   of a transport, applying rules L1 to L7 and L9 record by record. A real image is driven against it and
//!   proves alone, without the engine. (L8 cannot be checked from records: it is proven per framer by
//!   feeding [`Checker::wire`] to an independent reader of the protocol with END withheld.)
//! * [`Line`]: the PLUGIN side. A complete transport for a protocol of one line per message, small enough
//!   to be read whole, which the engine's transport adapter is driven against, and which can be told to
//!   break each of L1 to L7 and L9 in turn so the adapter's fault for each is proven.
//!
//! Both sides read and write through [`crate::memio::records`], so the two real pieces they stand in for are held
//! to one statement of every record.

use std::collections::{HashMap, HashSet};

use crate::memio::records::{
    self, Answer, Bad, END_FAILED, END_FLUSH, END_NO_BODY, END_SHUTDOWN, Rec, RecordPut,
    SessionRec, WIRE_CONTROL, WIRE_PAYLOAD, WireEnd, WirePart, WireSealed, piece,
};

/// A rule of the output contract a transport's answer broke: FAULT BadRecords in the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Breach {
    /// A record that is not well formed (or the retired plain WRITE, 0x0100): rule L1.
    L1(Bad),
    /// A record names a stream that is not open.
    L2,
    /// A payload part on stream 0.
    L3,
    /// A second end mark for a stream.
    L4,
    /// A successful end before the engine's END or REFUSE.
    L5,
    /// At a successful end the payload bytes are not the body bytes the engine emitted (nor zero with
    /// END_NO_BODY).
    L6,
    /// A part after END_SHUTDOWN.
    L7,
    /// A sealed slot out of order, overlapping, past its length, or not covered before the stream's first
    /// payload part or its successful end.
    L9,
    /// `begin` did not answer exactly one SESSION record first, or another answer carried one.
    Session,
}

/// The retired plain write of transport 1.
const RETIRED_WRITE: u16 = 0x0100;

#[derive(Default)]
struct Open {
    /// The engine's END or REFUSE piece was emitted.
    engine_ended: bool,
    /// The engine refused the stream: its text is not counted (rule L6).
    refused: bool,
    body_given: u64,
    payload: u64,
    /// The lengths of the sealed slots the engine declared in this stream's head.
    slots: Vec<u32>,
    /// The slot being covered and how much of it is.
    slot: usize,
    covered: u32,
}

impl Open {
    fn slots_covered(&self) -> bool {
        self.slot == self.slots.len()
    }
}

/// How a stream's output ended, for the test to assert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ending {
    /// The stream.
    pub stream: u64,
    /// END_FLUSH, END_SHUTDOWN or END_FAILED.
    pub how: u32,
    /// The end mark's argument.
    pub arg: u32,
    /// The stream's payload bytes on the wire.
    pub payload: u64,
}

/// The host side: checks every answer of one transport session against the output contract.
#[derive(Default)]
pub struct Checker {
    open: HashMap<u64, Open>,
    ended: Vec<Ending>,
    shutdown: bool,
    session: Option<SessionRec>,
    /// The connection's bytes in order. A sealed value appears as `len` copies of its slot's fill byte
    /// (`b'A' + slot`), so a test sees which slot went where.
    wire: Vec<u8>,
    /// Bytes written on stream 0.
    control_zero: u64,
    /// Stream ids a dial opened (STREAM_OPENED) whose answer head (STREAM_HEAD) has not come yet. A dial's
    /// answer names the stream its request opened, once, whether or not the request's output has ended.
    awaiting_answer: HashSet<u64>,
}

impl Checker {
    /// A checker for a session about to begin.
    pub fn new() -> Self {
        Self::default()
    }

    /// A session begun with CONN_UPGRADED: stream 1 is open from `begin`.
    pub fn upgraded() -> Self {
        let mut c = Self::default();
        c.open.insert(1, Open::default());
        c
    }

    /// The engine emitted a HEAD on `stream` declaring sealed slots of these lengths, in order.
    pub fn emitted_head(&mut self, stream: u64, sealed: &[u32]) {
        if let Some(s) = self.open.get_mut(&stream) {
            s.slots = sealed.to_vec();
        }
    }

    /// The engine emitted `len` BODY bytes on `stream`.
    pub fn emitted_body(&mut self, stream: u64, len: usize) {
        if let Some(s) = self.open.get_mut(&stream) {
            s.body_given += len as u64;
        }
    }

    /// The engine emitted END on `stream`.
    pub fn emitted_end(&mut self, stream: u64) {
        if let Some(s) = self.open.get_mut(&stream) {
            s.engine_ended = true;
        }
    }

    /// The engine emitted REFUSE on `stream`.
    pub fn emitted_refuse(&mut self, stream: u64) {
        if let Some(s) = self.open.get_mut(&stream) {
            s.engine_ended = true;
            s.refused = true;
        }
    }

    /// Reads the answer to `begin`: SESSION first, exactly once, then as any answer.
    pub fn begin(&mut self, answer: &[u8]) -> Result<SessionRec, Breach> {
        let mut records = Answer::new(answer);
        let session = match records.next() {
            Some(Ok(Rec::Session(s))) => s,
            Some(Err(bad)) => return Err(Breach::L1(bad)),
            _ => return Err(Breach::Session),
        };
        self.session = Some(session);
        for rec in records {
            self.record(rec.map_err(Breach::L1)?)?;
        }
        Ok(session)
    }

    /// Reads one answer (to `ingest`, `emit`, `timer` or `event`), record by record. On a breach nothing of
    /// the answer counts: the caller ends the session, as the engine does.
    pub fn answer(&mut self, answer: &[u8]) -> Result<(), Breach> {
        for rec in Answer::new(answer) {
            self.record(rec.map_err(Breach::L1)?)?;
        }
        Ok(())
    }

    /// Reads the answer to an `emit(0, HEAD ..)` on a dial. The stream it opens is not known before the
    /// answer, so what the engine emitted with the head (the sealed slots it declared, `body` bytes, its
    /// END) is counted for the stream at its STREAM_OPENED, ahead of the parts that follow it. Returns the
    /// stream; `None` when the session answered STREAM_BUSY (and then nothing else: anything else is L2).
    pub fn opening(
        &mut self,
        answer: &[u8],
        sealed: &[u32],
        body: usize,
        end: bool,
    ) -> Result<Option<u64>, Breach> {
        let mut opened = None;
        let mut busy = false;
        for rec in Answer::new(answer) {
            let rec = rec.map_err(Breach::L1)?;
            if busy {
                return Err(Breach::L2);
            }
            match rec {
                Rec::Busy if opened.is_none() => busy = true,
                Rec::Opened(stream) if opened.is_none() => {
                    self.record(rec)?;
                    self.emitted_head(stream, sealed);
                    self.emitted_body(stream, body);
                    if end {
                        self.emitted_end(stream);
                    }
                    opened = Some(stream);
                }
                Rec::Busy | Rec::Opened(_) => return Err(Breach::L2),
                other => self.record(other)?,
            }
        }
        if opened.is_none() && !busy {
            return Err(Breach::L2);
        }
        Ok(opened)
    }

    fn record(&mut self, rec: Rec<'_>) -> Result<(), Breach> {
        match rec {
            Rec::Session(_) => Err(Breach::Session),
            Rec::Head { stream, .. } if self.awaiting_answer.remove(&stream) => Ok(()),
            Rec::Head { stream, .. } | Rec::Opened(stream) => {
                if stream == 0 || self.open.contains_key(&stream) || self.was_ended(stream) {
                    return Err(Breach::L2);
                }
                self.open.insert(stream, Open::default());
                if matches!(rec, Rec::Opened(_)) {
                    self.awaiting_answer.insert(stream);
                }
                Ok(())
            }
            Rec::Part(part, bytes) => self.part(part, bytes),
            Rec::Sealed(sealed) => self.sealed(sealed),
            Rec::End(end) => self.end(end),
            Rec::Other(RETIRED_WRITE, _) => Err(Breach::L1(Bad::Value)),
            Rec::Reset(_) | Rec::Busy | Rec::NoNewStreams | Rec::Close(_) | Rec::Other(..) => {
                Ok(())
            }
        }
    }

    fn was_ended(&self, stream: u64) -> bool {
        self.ended.iter().any(|e| e.stream == stream)
    }

    fn part(&mut self, part: WirePart, bytes: &[u8]) -> Result<(), Breach> {
        if self.shutdown {
            return Err(Breach::L7);
        }
        if part.stream == 0 {
            if part.class != WIRE_CONTROL {
                return Err(Breach::L3);
            }
            self.control_zero += bytes.len() as u64;
            self.wire.extend_from_slice(bytes);
            return Ok(());
        }
        let s = self.open.get_mut(&part.stream).ok_or(Breach::L2)?;
        if part.class == WIRE_PAYLOAD {
            if !s.slots_covered() {
                return Err(Breach::L9);
            }
            s.payload += bytes.len() as u64;
        }
        self.wire.extend_from_slice(bytes);
        Ok(())
    }

    fn sealed(&mut self, sealed: WireSealed) -> Result<(), Breach> {
        if self.shutdown {
            return Err(Breach::L7);
        }
        let s = self.open.get_mut(&sealed.stream).ok_or(Breach::L2)?;
        let want = *s.slots.get(s.slot).ok_or(Breach::L9)?;
        let in_order = sealed.slot as usize == s.slot && sealed.offset == s.covered;
        let fits = sealed
            .offset
            .checked_add(sealed.len)
            .is_some_and(|end| end <= want);
        if !in_order || !fits || s.payload != 0 {
            return Err(Breach::L9);
        }
        s.covered += sealed.len;
        if s.covered == want {
            s.slot += 1;
            s.covered = 0;
        }
        let fill = b'A'.wrapping_add(sealed.slot as u8);
        self.wire
            .extend(std::iter::repeat_n(fill, sealed.len as usize));
        Ok(())
    }

    fn end(&mut self, end: WireEnd) -> Result<(), Breach> {
        if self.was_ended(end.stream) {
            return Err(Breach::L4);
        }
        let s = self.open.remove(&end.stream).ok_or(Breach::L2)?;
        if end.how != END_FAILED {
            if !s.engine_ended {
                return Err(Breach::L5);
            }
            if !s.slots_covered() {
                return Err(Breach::L9);
            }
            let body_ok = s.refused
                || (end.arg == 0 && s.payload == s.body_given)
                || (end.arg == END_NO_BODY && s.payload == 0);
            if !body_ok {
                return Err(Breach::L6);
            }
            if end.how == END_SHUTDOWN {
                self.shutdown = true;
            }
        }
        self.ended.push(Ending {
            stream: end.stream,
            how: end.how,
            arg: end.arg,
            payload: s.payload,
        });
        Ok(())
    }

    /// Every byte of the connection so far, in order (a sealed value as its slot's fill byte).
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// How `stream`'s output ended, once it has.
    pub fn ending(&self, stream: u64) -> Option<Ending> {
        self.ended.iter().copied().find(|e| e.stream == stream)
    }

    /// The streams still open.
    pub fn open(&self) -> usize {
        self.open.len()
    }

    /// The SESSION record `begin` answered.
    pub fn session(&self) -> Option<SessionRec> {
        self.session
    }

    /// Bytes written on stream 0.
    pub fn connection_bytes(&self) -> u64 {
        self.control_zero
    }
}

/// The one rule [`Line`] is told to break, for the adapter's fault tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Break {
    /// The retired plain WRITE instead of a part.
    L1,
    /// A part on a stream never announced.
    L2,
    /// A payload part on stream 0.
    L3,
    /// Two end marks for one stream.
    L4,
    /// END_FLUSH before the engine's END.
    L5,
    /// One payload byte fewer than the engine gave, ended END_FLUSH with argument 0.
    L6,
    /// A part after END_SHUTDOWN.
    L7,
    /// The first payload part before the sealed slot is covered.
    L9,
}

/// The reference transport: one message per line.
///
/// Accepted side (the role the first boot test uses): the far end sends `<text>\n` per request; each is a
/// stream (numbered from 1) announced by STREAM_HEAD with the text as an H_PATH-shaped tail. The answer the
/// engine emits goes out as `<head bytes>|` (control), the body bytes (payload), and `\n` (control) at END:
/// the line end is the unit that completes the message, so it is written only at END (rule L8), followed by
/// WIRE_END(END_FLUSH). A sealed slot of the head goes out as a WIRE_SEALED between `<head bytes>` and `|`.
#[derive(Default)]
pub struct Line {
    next: u64,
    partial: Vec<u8>,
    /// Streams announced whose message has not ended: the payload bytes written for each.
    open: HashMap<u64, u64>,
    /// The rule to break, if any.
    pub breaks: Option<Break>,
}

/// The tag a STREAM_HEAD's tail carries the request text under (H_PATH of the head vocabulary).
const H_PATH: u16 = 0x0021;

impl Line {
    /// A reference transport that keeps every rule.
    pub fn new() -> Self {
        Line {
            next: 1,
            ..Self::default()
        }
    }

    /// One that breaks `rule` at its first chance.
    pub fn breaking(rule: Break) -> Self {
        Line {
            breaks: Some(rule),
            ..Self::new()
        }
    }

    /// `begin`: SESSION (no multiplexing) and nothing else.
    pub fn begin<W: RecordPut>(&mut self, out: &mut W) -> Result<(), W::Full> {
        SessionRec::default().put(out)
    }

    /// `ingest`: every complete line is a request: STREAM_HEAD with SH_END_STREAM.
    pub fn ingest<W: RecordPut>(&mut self, bytes: &[u8], out: &mut W) -> Result<(), W::Full> {
        self.partial.extend_from_slice(bytes);
        while let Some(at) = self.partial.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=at).collect();
            let text = &line[..line.len() - 1];
            let stream = self.next;
            self.next += 1;
            self.open.insert(stream, 0);
            // StreamHead { stream, flags = SH_END_STREAM, _r } then one nested H_PATH record.
            let mut fixed = [0u8; 16];
            fixed[..8].copy_from_slice(&stream.to_le_bytes());
            fixed[8..12].copy_from_slice(&1u32.to_le_bytes());
            let mut nested = records::Buf::default();
            let Ok(()) = nested.put_parts(H_PATH, &[text]);
            out.put_parts(records::tag::STREAM_HEAD, &[&fixed, &nested.0])?;
        }
        Ok(())
    }

    /// `emit`: the pieces of one answer. `sealed`: the length of the one sealed slot the head declares, if any.
    pub fn emit<W: RecordPut>(
        &mut self,
        stream: u64,
        pieces: u32,
        blobs: &[&[u8]],
        sealed: Option<u32>,
        out: &mut W,
    ) -> Result<(), W::Full> {
        let control = WirePart {
            stream,
            class: WIRE_CONTROL,
        };
        let payload = WirePart {
            stream,
            class: WIRE_PAYLOAD,
        };
        let mut blobs = blobs.iter().copied();
        if pieces & piece::HEAD != 0 {
            let head = blobs.next().unwrap_or_default();
            match self.breaks {
                Some(Break::L1) => out.put_parts(RETIRED_WRITE, &[head])?,
                Some(Break::L2) => WirePart {
                    stream: stream + 1_000,
                    class: WIRE_CONTROL,
                }
                .put(out, b"?")?,
                Some(Break::L3) => WirePart {
                    stream: 0,
                    class: WIRE_PAYLOAD,
                }
                .put(out, b"?")?,
                Some(Break::L5) => WireEnd {
                    stream,
                    how: END_FLUSH,
                    arg: 0,
                }
                .put(out)?,
                _ => {}
            }
            if !head.is_empty() {
                control.put(out, head)?;
            }
            if let Some(len) = sealed {
                if self.breaks == Some(Break::L9) {
                    payload.put(out, b"?")?;
                }
                WireSealed {
                    stream,
                    slot: 0,
                    offset: 0,
                    len,
                }
                .put(out)?;
            }
            control.put(out, b"|")?;
        }
        if pieces & piece::BODY != 0 {
            let body = blobs.next().unwrap_or_default();
            let body = match self.breaks {
                Some(Break::L6) if !body.is_empty() => &body[..body.len() - 1],
                _ => body,
            };
            if !body.is_empty() {
                payload.put(out, body)?;
                *self.open.entry(stream).or_default() += body.len() as u64;
            }
        }
        if pieces & piece::END != 0 {
            control.put(out, b"\n")?;
            let shutdown = self.breaks == Some(Break::L7);
            let end = WireEnd {
                stream,
                how: if shutdown { END_SHUTDOWN } else { END_FLUSH },
                arg: 0,
            };
            end.put(out)?;
            self.open.remove(&stream);
            if self.breaks == Some(Break::L4) {
                end.put(out)?;
            }
            if shutdown {
                WirePart {
                    stream: 0,
                    class: WIRE_CONTROL,
                }
                .put(out, b"?")?;
            }
        }
        if pieces & (piece::RESET | piece::REFUSE) != 0 {
            WireEnd {
                stream,
                how: END_FAILED,
                arg: 0,
            }
            .put(out)?;
            self.open.remove(&stream);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memio::records::Buf;

    /// One whole exchange of the reference transport against the reference host; `breaks` as told.
    fn exchange(breaks: Option<Break>, sealed: Option<u32>) -> Result<Checker, Breach> {
        let mut line = Line::new();
        line.breaks = breaks;
        let mut host = Checker::new();
        let mut out = Buf::default();
        let Ok(()) = line.begin(&mut out);
        host.begin(&out.0)?;
        let mut out = Buf::default();
        let Ok(()) = line.ingest(b"/healthz\n", &mut out);
        host.answer(&out.0)?;
        // The head alone first, so an end stated before the engine's END is seen as that (rule L5).
        host.emitted_head(1, sealed.as_slice());
        let mut out = Buf::default();
        let Ok(()) = line.emit(1, piece::HEAD, &[b"200"], sealed, &mut out);
        host.answer(&out.0)?;
        host.emitted_body(1, 2);
        host.emitted_end(1);
        let mut out = Buf::default();
        let Ok(()) = line.emit(1, piece::BODY | piece::END, &[b"ok"], None, &mut out);
        host.answer(&out.0)?;
        Ok(host)
    }

    #[test]
    fn a_kept_exchange_is_whole_and_its_wire_is_the_line() {
        let host = exchange(None, None).unwrap();
        assert_eq!(host.wire(), b"200|ok\n");
        let end = host.ending(1).unwrap();
        assert_eq!((end.how, end.arg, end.payload), (END_FLUSH, 0, 2));
        assert_eq!(host.open(), 0);
    }

    #[test]
    fn a_sealed_slot_is_written_by_the_host_in_its_place() {
        let host = exchange(None, Some(4)).unwrap();
        assert_eq!(host.wire(), b"200AAAA|ok\n");
    }

    /// A dial's answer head names the stream STREAM_OPENED opened, once, also after the request's output
    /// ended; a second head on it, or a head on a stream no dial opened and still open, is L2.
    #[test]
    fn a_dials_answer_head_names_its_opened_stream_once() {
        let mut host = Checker::new();
        host.record(Rec::Opened(1)).unwrap();
        host.emitted_end(1);
        host.record(Rec::End(WireEnd {
            stream: 1,
            how: END_FLUSH,
            arg: 0,
        }))
        .unwrap();
        host.record(Rec::Head {
            stream: 1,
            flags: 0,
        })
        .unwrap();
        assert_eq!(
            host.record(Rec::Head {
                stream: 1,
                flags: 0
            }),
            Err(Breach::L2)
        );
        host.record(Rec::Head {
            stream: 3,
            flags: 0,
        })
        .unwrap();
        assert_eq!(
            host.record(Rec::Head {
                stream: 3,
                flags: 0
            }),
            Err(Breach::L2)
        );
    }

    /// A dial's opening answer is one STREAM_OPENED or one STREAM_BUSY: neither, both or a second is L2.
    #[test]
    fn fix1_an_opening_answers_exactly_one_opened_or_busy() {
        let opened = |out: &mut Buf, stream: u64| {
            let Ok(()) = out.put_parts(records::tag::STREAM_OPENED, &[&stream.to_le_bytes()]);
        };
        let busy = |out: &mut Buf| {
            let Ok(()) = records::put_stream_busy(out);
        };
        let judge = |out: &Buf| Checker::new().opening(&out.0, &[], 0, false);

        let mut one = Buf::default();
        opened(&mut one, 1);
        assert_eq!(judge(&one), Ok(Some(1)));
        let mut both = one.clone();
        busy(&mut both);
        assert_eq!(judge(&both), Err(Breach::L2), "opened, then busy");
        let mut twice = one.clone();
        opened(&mut twice, 3);
        assert_eq!(judge(&twice), Err(Breach::L2), "a second stream");
        assert_eq!(judge(&Buf::default()), Err(Breach::L2), "neither");
        let mut full = Buf::default();
        busy(&mut full);
        assert_eq!(judge(&full), Ok(None));
    }

    #[test]
    fn each_broken_rule_is_the_breach_of_that_rule() {
        let cases = [
            (Break::L1, Breach::L1(Bad::Value)),
            (Break::L2, Breach::L2),
            (Break::L3, Breach::L3),
            (Break::L4, Breach::L4),
            (Break::L5, Breach::L5),
            (Break::L6, Breach::L6),
            (Break::L7, Breach::L7),
        ];
        for (rule, breach) in cases {
            assert_eq!(exchange(Some(rule), None).err(), Some(breach), "{rule:?}");
        }
        assert_eq!(exchange(Some(Break::L9), Some(4)).err(), Some(Breach::L9));
    }
}
