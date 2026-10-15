// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transport output grammar validator (`WirePart`, `WireSealed`, `WireEnd`, rules L1..=L7 and L9).
//!
//! Shared by the engine's transport adapter and conformance tests; holds one entry per open stream
//! and validates records in order via `asked` + `record`.

use zerocopy::FromBytes;

use crate::transport::{
    E_BODY, E_END, E_HEAD, E_REFUSE, END_FAILED, END_FLUSH, END_NO_BODY, END_SHUTDOWN, StreamHead,
    WIRE_CONTROL, WIRE_PAYLOAD, WireEnd, WirePart, WireSealed, tag,
};

/// Which rule an answer broke. Every breach is FAULT BadRecords for the whole answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rule {
    /// A wire record is malformed: a short or over-long fixed part, a non-zero `_r`, an empty WIRE_PART,
    /// an unknown class, `how` or `arg`, a zero-length WIRE_SEALED.
    Record,
    /// L2: the record names a stream that is neither 0 nor open.
    L2,
    /// L3: a PAYLOAD part (or a sealed part or an end) on stream 0.
    L3,
    /// L4: a second end for a stream within one answer, or a record naming a stream after its end.
    L4,
    /// L5: END_FLUSH or END_SHUTDOWN the engine did not ask for.
    L5,
    /// L6: the stream's PAYLOAD bytes are not the body bytes the engine gave (or END_NO_BODY with payload).
    L6,
    /// L7: a part after END_SHUTDOWN.
    L7,
    /// L9: a sealed slot out of order, overrun, or not covered before the first payload or the end.
    L9,
}

/// A breach: the rule and the stream the record named.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Breach {
    pub rule: Rule,
    pub stream: u64,
}

/// What one accepted record means for the engine's writer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part<'a> {
    /// Write these bytes; they belong to `stream`; `payload` says which class.
    Bytes {
        stream: u64,
        payload: bool,
        bytes: &'a [u8],
    },
    /// Write bytes `offset..offset + len` of the engine's sealed value `slot` of `stream` here.
    Sealed {
        stream: u64,
        slot: u32,
        offset: u32,
        len: u32,
    },
    /// The stream's output has ended. `how` and `arg` as the record states; `payload` = the PAYLOAD bytes
    /// the stream wrote in all (the delivery record's body count).
    End {
        stream: u64,
        how: u32,
        arg: u32,
        payload: u64,
    },
    /// Not a wire record (an event, a statement): the adapter's own decoder takes it.
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Nothing,
    End,
    Refuse,
}

struct Stream {
    id: u64,
    /// PAYLOAD bytes written so far.
    payload: u64,
    /// Body bytes the engine gave with E_BODY.
    given: u64,
    asked: Asked,
    /// The lengths of the sealed slots the engine declared for the stream, in slot order.
    sealed: Vec<u32>,
    /// The next sealed byte expected: (slot, offset).
    next: (usize, u32),
}

impl Stream {
    fn new(id: u64, sealed: Vec<u32>) -> Self {
        Stream {
            id,
            payload: 0,
            given: 0,
            asked: Asked::Nothing,
            sealed,
            next: (0, 0),
        }
    }
    /// Every declared slot is covered (zero-length slots need no part).
    fn covered(&mut self) -> bool {
        while self.sealed.get(self.next.0) == Some(&self.next.1) {
            self.next = (self.next.0 + 1, 0);
        }
        self.next.0 >= self.sealed.len()
    }
}

/// What a dial's set said, held until its stream is opened.
struct Pending {
    sealed: Vec<u32>,
    given: u64,
    asked: Asked,
}

/// The output state of one transport session.
#[derive(Default)]
pub struct Wire {
    /// Sorted by id: every record is judged by a lookup here, on sessions that hold hundreds of streams.
    open: Vec<Stream>,
    /// What an `emit` of E_HEAD on stream 0 (a dial) said, waiting for the STREAM_OPENED of its answer:
    /// the sealed lengths, the body bytes given, and whether the set ended or refused the message.
    pending: Option<Pending>,
    /// The engine dialled on this session (an `emit` of E_HEAD on stream 0): it is a dialled
    /// connection, whose STREAM_HEADs are the answers of streams it opened, never new streams.
    dialled: bool,
    shutdown: bool,
    /// Whether this transport instance declared `D_ANSWER_SLAB` (fail closed by default).
    answer_slab: bool,
}

impl Wire {
    pub fn new() -> Self {
        Wire::default()
    }

    /// Configures whether `tag::ANSWER_SLAB` is permitted on this session (`D_ANSWER_SLAB`).
    #[must_use]
    pub fn with_answer_slab(mut self, enabled: bool) -> Self {
        self.answer_slab = enabled;
        self
    }

    /// Sets whether `tag::ANSWER_SLAB` is permitted on this session (`D_ANSWER_SLAB`).
    pub fn set_answer_slab(&mut self, enabled: bool) {
        self.answer_slab = enabled;
    }

    /// Whether this session declared `D_ANSWER_SLAB`.
    #[must_use]
    pub fn allows_answer_slab(&self) -> bool {
        self.answer_slab
    }

    /// How many streams are open.
    pub fn open_streams(&self) -> usize {
        self.open.len()
    }

    /// The index of `stream` in `open`, or where it would be opened.
    fn find(&self, stream: u64) -> Result<usize, usize> {
        self.open.binary_search_by_key(&stream, |s| s.id)
    }

    fn at(&mut self, stream: u64) -> Option<&mut Stream> {
        let at = self.find(stream).ok()?;
        self.open.get_mut(at)
    }

    /// The engine is about to `emit` on `stream`: `pieces` as it sends them, `body` = the bytes of its
    /// E_BODY entry (0 without one), `sealed` = the value length of each H_SEALED_* record of its E_HEAD
    /// entry, in order (empty without any). For E_HEAD on stream 0 (a dial) the slots attach to the stream
    /// the answer's STREAM_OPENED announces.
    pub fn asked(&mut self, stream: u64, pieces: u32, body: u64, sealed: &[u32]) {
        if stream == 0 {
            if pieces & E_HEAD != 0 {
                self.dialled = true;
                self.pending = Some(Pending {
                    sealed: sealed.to_vec(),
                    given: if pieces & E_BODY != 0 { body } else { 0 },
                    asked: if pieces & E_REFUSE != 0 {
                        Asked::Refuse
                    } else if pieces & E_END != 0 {
                        Asked::End
                    } else {
                        Asked::Nothing
                    },
                });
            }
            return;
        }
        let Some(s) = self.at(stream) else {
            return;
        };
        if pieces & E_HEAD != 0 && !sealed.is_empty() {
            s.sealed = sealed.to_vec();
            s.next = (0, 0);
        }
        if pieces & E_BODY != 0 {
            s.given = s.given.saturating_add(body);
        }
        if pieces & E_REFUSE != 0 {
            s.asked = Asked::Refuse;
        } else if pieces & E_END != 0 {
            s.asked = Asked::End;
        }
    }

    /// The dial's `emit(0, E_HEAD ..)` was answered STREAM_BUSY: nothing was opened, nothing is pending.
    pub fn busy(&mut self) {
        self.pending = None;
    }

    /// A session begun with CONN_UPGRADED serves the upgraded exchange as `stream` (1): it is open from
    /// `begin`, before any record. Called by the adapter before it judges the `begin` answer.
    pub fn adopt(&mut self, stream: u64) {
        if stream != 0
            && let Err(at) = self.find(stream)
        {
            self.open.insert(at, Stream::new(stream, Vec::new()));
        }
    }

    /// The engine itself ended `stream` without the transport (a session cut, a reset it sent).
    pub fn forget(&mut self, stream: u64) {
        if let Ok(at) = self.find(stream) {
            self.open.remove(at);
        }
    }

    /// Notes an accepted stream head (L2): opens `stream` on server sessions if not already open.
    pub fn note_head(&mut self, stream: u64) {
        if !self.dialled {
            self.adopt(stream);
        }
    }

    /// Notes a dialled stream opening (L2): attaches pending `asked` state to `stream`.
    pub fn note_opened(&mut self, id: u64) {
        if id != 0
            && let Err(at) = self.find(id)
        {
            let stream = match self.pending.take() {
                Some(p) => {
                    let mut stream = Stream::new(id, p.sealed);
                    stream.given = p.given;
                    stream.asked = p.asked;
                    stream
                }
                None => Stream::new(id, Vec::new()),
            };
            self.open.insert(at, stream);
        }
    }

    /// Validates a wire byte slice (`WIRE_CONTROL` or `WIRE_PAYLOAD`) against L2/L3/L7/L9.
    pub fn check_part<'a>(
        &mut self,
        stream: u64,
        payload: bool,
        bytes: &'a [u8],
    ) -> Result<Part<'a>, Breach> {
        let breach = |rule| Breach { rule, stream };
        if bytes.is_empty() {
            return Err(breach(Rule::Record));
        }
        if self.shutdown {
            return Err(breach(Rule::L7));
        }
        if stream == 0 {
            return if payload {
                Err(breach(Rule::L3))
            } else {
                Ok(Part::Bytes {
                    stream,
                    payload,
                    bytes,
                })
            };
        }
        let Some(s) = self.at(stream) else {
            return Err(breach(Rule::L2));
        };
        if payload {
            if !s.covered() {
                return Err(breach(Rule::L9));
            }
            s.payload = s.payload.saturating_add(bytes.len() as u64);
        }
        Ok(Part::Bytes {
            stream,
            payload,
            bytes,
        })
    }

    /// Validates a sealed-head splice (`WIRE_SEALED`) against L2/L3/L7/L9.
    pub fn check_sealed(
        &mut self,
        stream: u64,
        slot: u32,
        offset: u32,
        len: u32,
    ) -> Result<Part<'static>, Breach> {
        let breach = |rule| Breach { rule, stream };
        if len == 0 {
            return Err(breach(Rule::Record));
        }
        if self.shutdown {
            return Err(breach(Rule::L7));
        }
        if stream == 0 {
            return Err(breach(Rule::L3));
        }
        let Some(s) = self.at(stream) else {
            return Err(breach(Rule::L2));
        };
        let _ = s.covered();
        let (want_slot, want_offset) = s.next;
        let Some(&whole) = s.sealed.get(want_slot) else {
            return Err(breach(Rule::L9));
        };
        let end = offset.checked_add(len);
        if slot as usize != want_slot || offset != want_offset || !end.is_some_and(|e| e <= whole) {
            return Err(breach(Rule::L9));
        }
        s.next = (want_slot, want_offset + len);
        Ok(Part::Sealed {
            stream,
            slot,
            offset,
            len,
        })
    }

    /// Validates a stream output completion (`WIRE_END`) against L3/L4/L5/L6/L9.
    pub fn check_end(&mut self, stream: u64, how: u32, arg: u32) -> Result<Part<'static>, Breach> {
        let breach = |rule| Breach { rule, stream };
        if stream == 0 {
            return Err(breach(Rule::L3));
        }
        let Ok(at) = self.find(stream) else {
            return Err(breach(Rule::L4));
        };
        let Some(s) = self.open.get_mut(at) else {
            return Err(breach(Rule::L4));
        };
        match how {
            END_FAILED => {}
            END_FLUSH | END_SHUTDOWN => {
                if !matches!(arg, 0 | END_NO_BODY) {
                    return Err(breach(Rule::Record));
                }
                if !s.covered() {
                    return Err(breach(Rule::L9));
                }
                match s.asked {
                    Asked::Nothing => return Err(breach(Rule::L5)),
                    Asked::Refuse => {}
                    Asked::End => {
                        let whole = s.payload == s.given && arg == 0;
                        let none = s.payload == 0 && arg == END_NO_BODY;
                        if !(whole || none) {
                            return Err(breach(Rule::L6));
                        }
                    }
                }
            }
            _ => return Err(breach(Rule::Record)),
        }
        let payload = s.payload;
        self.open.remove(at);
        if how == END_SHUTDOWN {
            self.shutdown = true;
        }
        Ok(Part::End {
            stream,
            how,
            arg,
            payload,
        })
    }

    /// Judge the next record of an answer, in answer order.
    pub fn record<'a>(&mut self, tag_: u16, body: &'a [u8]) -> Result<Part<'a>, Breach> {
        match tag_ {
            tag::STREAM_HEAD => {
                if let Ok((head, _)) = StreamHead::read_from_prefix(body) {
                    self.note_head(head.stream);
                }
                Ok(Part::Other)
            }
            tag::STREAM_OPENED => {
                let id = body
                    .get(..8)
                    .and_then(|b| b.try_into().ok())
                    .map(u64::from_le_bytes)
                    .unwrap_or(0);
                self.note_opened(id);
                Ok(Part::Other)
            }
            tag::WIRE_PART => self.part(body),
            tag::WIRE_SEALED => self.sealed(body),
            tag::WIRE_END => self.end(body),
            _ => Ok(Part::Other),
        }
    }

    fn part<'a>(&mut self, body: &'a [u8]) -> Result<Part<'a>, Breach> {
        let Ok((rec, bytes)) = WirePart::read_from_prefix(body) else {
            return Err(Breach {
                rule: Rule::Record,
                stream: 0,
            });
        };
        if rec._r != 0 || !matches!(rec.class, WIRE_CONTROL | WIRE_PAYLOAD) {
            return Err(Breach {
                rule: Rule::Record,
                stream: rec.stream,
            });
        }
        self.check_part(rec.stream, rec.class == WIRE_PAYLOAD, bytes)
    }

    fn sealed<'a>(&mut self, body: &'a [u8]) -> Result<Part<'a>, Breach> {
        let Ok(rec) = WireSealed::read_from_bytes(body) else {
            return Err(Breach {
                rule: Rule::Record,
                stream: 0,
            });
        };
        if rec._r != 0 {
            return Err(Breach {
                rule: Rule::Record,
                stream: rec.stream,
            });
        }
        self.check_sealed(rec.stream, rec.slot, rec.offset, rec.len)
    }

    fn end<'a>(&mut self, body: &'a [u8]) -> Result<Part<'a>, Breach> {
        let Ok(rec) = WireEnd::read_from_bytes(body) else {
            return Err(Breach {
                rule: Rule::Record,
                stream: 0,
            });
        };
        self.check_end(rec.stream, rec.how, rec.arg)
    }
}

#[cfg(test)]
mod tests {
    use zerocopy::IntoBytes;

    use super::*;

    fn head(stream: u64) -> Vec<u8> {
        StreamHead {
            stream,
            flags: 0,
            _r: 0,
        }
        .as_bytes()
        .to_vec()
    }
    fn part(stream: u64, class: u32, bytes: &[u8]) -> Vec<u8> {
        let mut body = WirePart {
            stream,
            class,
            _r: 0,
        }
        .as_bytes()
        .to_vec();
        body.extend_from_slice(bytes);
        body
    }
    fn sealed(stream: u64, slot: u32, offset: u32, len: u32) -> Vec<u8> {
        WireSealed {
            stream,
            slot,
            offset,
            len,
            _r: 0,
        }
        .as_bytes()
        .to_vec()
    }
    fn end(stream: u64, how: u32, arg: u32) -> Vec<u8> {
        WireEnd { stream, how, arg }.as_bytes().to_vec()
    }
    fn rule(got: Result<Part<'_>, Breach>) -> Option<Rule> {
        got.err().map(|b| b.rule)
    }

    #[test]
    fn a_whole_answer_is_accepted_and_counted() {
        let mut w = Wire::new();
        assert_eq!(w.record(tag::STREAM_HEAD, &head(1)), Ok(Part::Other));
        w.asked(1, E_HEAD | E_BODY | E_END, 4, &[]);
        assert!(
            w.record(tag::WIRE_PART, &part(1, WIRE_CONTROL, b"HTTP/1.1 200"))
                .is_ok()
        );
        assert!(
            w.record(tag::WIRE_PART, &part(1, WIRE_PAYLOAD, b"body"))
                .is_ok()
        );
        assert_eq!(
            w.record(tag::WIRE_END, &end(1, END_FLUSH, 0)),
            Ok(Part::End {
                stream: 1,
                how: END_FLUSH,
                arg: 0,
                payload: 4
            })
        );
        assert_eq!(w.open_streams(), 0);
        assert_eq!(
            rule(w.record(tag::WIRE_PART, &part(1, WIRE_CONTROL, b"x"))),
            Some(Rule::L2)
        );
    }

    #[test]
    fn each_rule_is_a_breach() {
        let mut w = Wire::new();
        assert_eq!(
            rule(w.record(tag::WIRE_PART, &part(9, WIRE_CONTROL, b"x"))),
            Some(Rule::L2)
        );
        assert_eq!(
            rule(w.record(tag::WIRE_PART, &part(0, WIRE_PAYLOAD, b"x"))),
            Some(Rule::L3)
        );
        assert!(
            w.record(tag::WIRE_PART, &part(0, WIRE_CONTROL, b"settings"))
                .is_ok()
        );
        assert_eq!(
            rule(w.record(tag::WIRE_PART, &part(0, WIRE_CONTROL, b""))),
            Some(Rule::Record)
        );
        let _ = w.record(tag::STREAM_HEAD, &head(1));
        // L5: an end the engine did not ask for.
        assert_eq!(
            rule(w.record(tag::WIRE_END, &end(1, END_FLUSH, 0))),
            Some(Rule::L5)
        );
        // L6: the payload is not the body given.
        w.asked(1, E_BODY | E_END, 4, &[]);
        let _ = w.record(tag::WIRE_PART, &part(1, WIRE_PAYLOAD, b"bo"));
        assert_eq!(
            rule(w.record(tag::WIRE_END, &end(1, END_FLUSH, 0))),
            Some(Rule::L6)
        );
        assert_eq!(
            rule(w.record(tag::WIRE_END, &end(1, END_FLUSH, END_NO_BODY))),
            Some(Rule::L6)
        );
        // END_FAILED needs no asking and ends the stream; a second end is L4.
        assert!(w.record(tag::WIRE_END, &end(1, END_FAILED, 7)).is_ok());
        assert_eq!(
            rule(w.record(tag::WIRE_END, &end(1, END_FAILED, 7))),
            Some(Rule::L4)
        );
        // L7: nothing after END_SHUTDOWN.
        let _ = w.record(tag::STREAM_HEAD, &head(3));
        w.asked(3, E_HEAD | E_END, 0, &[]);
        assert!(
            w.record(tag::WIRE_END, &end(3, END_SHUTDOWN, END_NO_BODY))
                .is_ok()
        );
        assert_eq!(
            rule(w.record(tag::WIRE_PART, &part(0, WIRE_CONTROL, b"x"))),
            Some(Rule::L7)
        );
    }

    #[test]
    fn sealed_slots_are_covered_in_order_before_payload_and_end() {
        let mut w = Wire::new();
        // A dial: the head on stream 0 declares two sealed values, of 5 and 3 bytes.
        w.asked(0, E_HEAD, 0, &[5, 3]);
        assert_eq!(
            w.record(tag::STREAM_OPENED, &7u64.to_le_bytes()),
            Ok(Part::Other)
        );
        assert!(
            w.record(tag::WIRE_PART, &part(7, WIRE_CONTROL, b"authorization: "))
                .is_ok()
        );
        assert_eq!(
            rule(w.record(tag::WIRE_SEALED, &sealed(7, 1, 0, 3))),
            Some(Rule::L9)
        );
        assert!(w.record(tag::WIRE_SEALED, &sealed(7, 0, 0, 2)).is_ok());
        assert_eq!(
            rule(w.record(tag::WIRE_PART, &part(7, WIRE_PAYLOAD, b"b"))),
            Some(Rule::L9)
        );
        assert_eq!(
            rule(w.record(tag::WIRE_SEALED, &sealed(7, 0, 2, 9))),
            Some(Rule::L9)
        );
        assert!(w.record(tag::WIRE_SEALED, &sealed(7, 0, 2, 3)).is_ok());
        w.asked(7, E_BODY | E_END, 1, &[]);
        assert_eq!(
            rule(w.record(tag::WIRE_END, &end(7, END_FLUSH, 0))),
            Some(Rule::L9)
        );
        assert!(w.record(tag::WIRE_SEALED, &sealed(7, 1, 0, 3)).is_ok());
        assert!(
            w.record(tag::WIRE_PART, &part(7, WIRE_PAYLOAD, b"b"))
                .is_ok()
        );
        assert!(w.record(tag::WIRE_END, &end(7, END_FLUSH, 0)).is_ok());
        assert_eq!(
            rule(w.record(tag::WIRE_SEALED, &sealed(0, 0, 0, 1))),
            Some(Rule::L3)
        );
    }

    // The two fits below are from designer `wire` (parts/solo-wire-fit.rs), carried on house/d-adapt.

    #[test]
    fn a_dialled_request_sent_as_one_set_ends_whole_in_the_answer_that_opened_it() {
        let mut w = Wire::new();
        w.asked(0, E_HEAD | E_BODY | E_END, 2, &[]);
        assert!(w.record(tag::STREAM_OPENED, &7u64.to_le_bytes()).is_ok());
        assert!(
            w.record(
                tag::WIRE_PART,
                &part(7, WIRE_CONTROL, b"POST / HTTP/1.1\r\n\r\n")
            )
            .is_ok()
        );
        assert!(
            w.record(tag::WIRE_PART, &part(7, WIRE_PAYLOAD, b"{}"))
                .is_ok()
        );
        assert!(w.record(tag::WIRE_END, &end(7, END_FLUSH, 0)).is_ok());
        assert_eq!(w.open_streams(), 0);
    }

    #[test]
    fn an_adopted_stream_is_open_from_begin() {
        let mut w = Wire::new();
        w.adopt(1);
        assert!(
            w.record(
                tag::WIRE_PART,
                &part(1, WIRE_CONTROL, b"HTTP/1.1 101 \r\n\r\n")
            )
            .is_ok()
        );
    }

    #[test]
    fn a_busy_dial_leaves_nothing_pending_for_the_next_stream() {
        let mut w = Wire::new();
        w.asked(0, E_HEAD | E_BODY | E_END, 2, &[4]);
        w.busy();
        // The next stream the session opens is not the refused dial: no end was asked of it.
        assert!(w.record(tag::STREAM_OPENED, &9u64.to_le_bytes()).is_ok());
        assert_eq!(
            rule(w.record(tag::WIRE_END, &end(9, END_FLUSH, 0))),
            Some(Rule::L5)
        );
    }

    #[test]
    fn the_answer_head_of_a_dialled_stream_opens_nothing_on_the_wire() {
        // A dialled session: each exchange's request is written and ended, then its answer's head comes
        // back as STREAM_HEAD. The answer is read, never written: the validator keeps nothing for it.
        let mut w = Wire::new();
        for id in [7u64, 9, 11] {
            w.asked(0, E_HEAD | E_BODY | E_END, 2, &[]);
            assert!(w.record(tag::STREAM_OPENED, &id.to_le_bytes()).is_ok());
            assert!(
                w.record(tag::WIRE_PART, &part(id, WIRE_PAYLOAD, b"{}"))
                    .is_ok()
            );
            assert!(w.record(tag::WIRE_END, &end(id, END_FLUSH, 0)).is_ok());
            assert_eq!(w.record(tag::STREAM_HEAD, &head(id)), Ok(Part::Other));
            assert_eq!(
                w.open_streams(),
                0,
                "stream {id}'s answer left an open stream"
            );
        }
        // A part naming an ended dialled stream is still a breach.
        assert_eq!(
            rule(w.record(tag::WIRE_PART, &part(7, WIRE_CONTROL, b"x"))),
            Some(Rule::L2)
        );
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod side_tests;
