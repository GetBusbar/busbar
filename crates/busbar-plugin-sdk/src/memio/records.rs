// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The records of the transport kind's one output scheme (transport 1.0, interface revision E.2), as plain
//! byte encoders and decoders with no dependency on a contract crate: the numbers, the fixed parts and the
//! rules of each. The contract crate (`busbar-kind-transport`) is the authority for every number here; this
//! module is what the helper, the reference transport and the reference host share, and every constant is
//! compared with the contract's by `numbers_match_the_contract` in the boundary tests.
//!
//! Layout rule (unchanged from transport 1): a record is an 8-byte head `{ tag: u16, _r: u16 = 0, len: u32 }`
//! followed by `len` body bytes; a body is a fixed part (`repr(C)`, little-endian on every target we build)
//! then a tail. A reader takes the fixed part by prefix: a longer fixed part from a newer writer is legal.

/// Record tags (call records of the transport kind, 0x0100..=0x017F).
pub mod tag {
    /// Close the connection. Body: `{ how: u32, _r: u32 }`.
    pub const CLOSE: u16 = 0x0101;
    /// Ask for a `timer` call. Body: `{ mono_ns: u64 }`.
    pub const WAKE_AT: u16 = 0x0102;
    /// A stream the far end opened (accepted side) or its answer's head (dialled side).
    pub const STREAM_HEAD: u16 = 0x0105;
    /// Inbound body bytes of a stream.
    pub const STREAM_BODY: u16 = 0x0106;
    /// The inbound side of a stream ended.
    pub const STREAM_END: u16 = 0x0107;
    /// The inbound side of a stream failed. Body: [`super::StreamReset`].
    pub const STREAM_RESET: u16 = 0x0108;
    /// Inbound trailers.
    pub const STREAM_TRAILERS: u16 = 0x0109;
    /// The stream a dialled session opened for `emit(0, HEAD)`.
    pub const STREAM_OPENED: u16 = 0x010A;
    /// Datagram out (not a part).
    pub const SEND_TO: u16 = 0x010D;
    /// The piece was taken whole and the stream's queue is at its mark.
    pub const STREAM_FULL: u16 = 0x0115;
    /// The stream's queue drained.
    pub const STREAM_WRITABLE: u16 = 0x0116;
    /// [`super::WirePart`] then the bytes, not empty. The only record that carries connection bytes.
    pub const WIRE_PART: u16 = 0x0119;
    /// [`super::WireEnd`], no tail. The last record that names its stream.
    pub const WIRE_END: u16 = 0x011A;
    /// [`super::WireSealed`], no tail. The engine writes the bytes of a sealed slot here.
    pub const WIRE_SEALED: u16 = 0x011B;
    /// [`super::SessionRec`], no tail. Exactly one, first in the answer to `begin` (after the shim's TOKEN).
    /// ASSUMED number: 0x011C, freed by RESPONSE_QUIESCENT, which never shipped.
    pub const SESSION: u16 = 0x011C;
    /// No fixed part, no tail. The only record of the answer to an `emit(0, HEAD)` the session cannot carry
    /// now. ASSUMED number.
    pub const STREAM_BUSY: u16 = 0x011D;
    /// No fixed part, no tail. The far end is closing: open streams finish, none may be opened.
    /// ASSUMED number.
    pub const NO_NEW_STREAMS: u16 = 0x011E;
}

/// `WirePart.class`: every byte that is not a body byte the engine gave for that stream.
pub const WIRE_CONTROL: u32 = 1;
/// `WirePart.class`: a byte that carries one byte of an `E_BODY` piece the engine emitted on that stream.
pub const WIRE_PAYLOAD: u32 = 2;

/// `WireEnd.how`: the message is complete on the wire once the engine has flushed through this point.
pub const END_FLUSH: u32 = 1;
/// `WireEnd.how`: complete only when the engine has shut the connection down; no part follows.
pub const END_SHUTDOWN: u32 = 2;
/// `WireEnd.how`: the framer will write nothing more for a message it did not complete.
pub const END_FAILED: u32 = 3;
/// `WireEnd.arg` of a successful end: the protocol carries no body for this message.
pub const END_NO_BODY: u32 = 1;

/// `SessionRec.flags`: the session carries several streams at once and takes `CONSUMED` credit.
pub const S_MULTIPLEX: u32 = 1;
/// `StreamReset.flags`: the far end guarantees it did not act on the stream.
pub const RESET_NOT_PROCESSED: u32 = 1;

/// `emit`'s pieces, a set in the fixed order HEAD, BODY, TRAILERS, END; `blobs` holds one entry per piece
/// present, in that order. RESET, REFUSE, CLOSE and CONSUMED come alone. ASSUMED bit values.
pub mod piece {
    /// The head records.
    pub const HEAD: u32 = 1 << 0;
    /// Body bytes.
    pub const BODY: u32 = 1 << 1;
    /// PAIR* trailers.
    pub const TRAILERS: u32 = 1 << 2;
    /// The message is complete (carries no blob).
    pub const END: u32 = 1 << 3;
    /// The engine stops the stream (`arg` = code; no blob).
    pub const RESET: u32 = 1 << 4;
    /// The engine refuses the stream (`arg` = status and flags; one blob: the text).
    pub const REFUSE: u32 = 1 << 5;
    /// The engine closes the session (stream 0; `arg` = reason; no blob).
    pub const CLOSE: u32 = 1 << 6;
    /// The engine's reader took `arg` inbound body bytes of the stream (multiplexing sessions only).
    pub const CONSUMED: u32 = 1 << 7;
    /// The engine found the session idle (stream 0; no blob): let go of the storage kept between
    /// messages. Sent only to an image that states `D_IDLE`.
    pub const IDLE: u32 = crate::transport::E_IDLE;
    /// The engine asks the datagram session to discard what it queued and has not sent on the stream
    /// (no blob, alone). Sent only to an image that states `D_FLUSH`.
    pub const FLUSH: u32 = crate::transport::E_FLUSH;
    /// Beside BODY only (no blob of its own): send the body at its media time, not at once. Sent only to an
    /// image that states `D_PACED`.
    pub const PACED: u32 = crate::transport::E_PACED;
    /// The pieces that may travel together.
    pub const TOGETHER: u32 = HEAD | BODY | TRAILERS | END;
}

/// The 8-byte record head.
const REC_HEAD: usize = 8;
/// The most bytes one WIRE_PART carries (a longer run is several parts, in order).
pub const PART_MAX: usize = 16 * 1024;

/// WIRE_PART's fixed part (16 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WirePart {
    /// 0 (the connection: control only) or an open stream.
    pub stream: u64,
    /// [`WIRE_CONTROL`] or [`WIRE_PAYLOAD`].
    pub class: u32,
}

/// WIRE_SEALED's fixed part (24 bytes). Always control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireSealed {
    /// The stream whose head declared the slot.
    pub stream: u64,
    /// The slot, numbered from 0 in the order the engine declared them in that head.
    pub slot: u32,
    /// The first byte of the slot this record covers.
    pub offset: u32,
    /// How many bytes it covers.
    pub len: u32,
}

/// WIRE_END's fixed part (16 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireEnd {
    /// The stream that ends.
    pub stream: u64,
    /// [`END_FLUSH`], [`END_SHUTDOWN`] or [`END_FAILED`].
    pub how: u32,
    /// With `END_FAILED` an opaque protocol diagnostic; with a successful end 0 or [`END_NO_BODY`].
    pub arg: u32,
}

/// SESSION's fixed part (16 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SessionRec {
    /// [`S_MULTIPLEX`] or 0.
    pub flags: u32,
    /// The most inbound body bytes of one stream the engine can be made to hold (0 without `S_MULTIPLEX`).
    pub stream_window: u32,
    /// The same for the whole connection.
    pub conn_window: u32,
}

/// STREAM_RESET's fixed part (16 bytes): `_r` of transport 1 became `flags`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamReset {
    /// The stream.
    pub stream: u64,
    /// The wire's code, or one of the codes outside every wire's space.
    pub code: u32,
    /// [`RESET_NOT_PROCESSED`] or 0.
    pub flags: u32,
}

/// What a record writer must offer: one record from parts written back to back. The contract's `Writer`
/// has exactly this method (`put_parts`); the blanket impl is in `crate::memio::abi`.
pub trait RecordPut {
    /// The writer has no room and cannot grow.
    type Full;
    /// One record: `tag`, then the parts as its body.
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Self::Full>;
    /// Proven-public non-secret record (e.g. `WIRE_PAYLOAD`); defaults to [`Self::put_parts`].
    fn put_parts_plain(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Self::Full> {
        self.put_parts(tag, parts)
    }
}

impl WirePart {
    /// The 16 fixed bytes.
    pub fn fixed(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&self.stream.to_le_bytes());
        b[8..12].copy_from_slice(&self.class.to_le_bytes());
        b
    }
    /// Writes one WIRE_PART. `bytes` is not empty and at most [`PART_MAX`] (the caller cuts).
    pub fn put<W: RecordPut>(&self, w: &mut W, bytes: &[u8]) -> Result<(), W::Full> {
        debug_assert!(!bytes.is_empty() && bytes.len() <= PART_MAX);
        if self.class == WIRE_PAYLOAD {
            w.put_parts_plain(tag::WIRE_PART, &[&self.fixed(), bytes])
        } else {
            w.put_parts(tag::WIRE_PART, &[&self.fixed(), bytes])
        }
    }
    /// Reads a WIRE_PART body: the label and the bytes.
    pub fn read(body: &[u8]) -> Result<(WirePart, &[u8]), Bad> {
        let (fixed, tail) = split(body, 16)?;
        let part = WirePart {
            stream: u64_at(fixed, 0),
            class: u32_at(fixed, 8),
        };
        if u32_at(fixed, 12) != 0 {
            return Err(Bad::Reserved);
        }
        if tail.is_empty() {
            return Err(Bad::EmptyPart);
        }
        if part.class != WIRE_CONTROL && part.class != WIRE_PAYLOAD {
            return Err(Bad::Value);
        }
        Ok((part, tail))
    }
}

impl WireSealed {
    /// The 24 fixed bytes.
    pub fn fixed(&self) -> [u8; 24] {
        let mut b = [0u8; 24];
        b[..8].copy_from_slice(&self.stream.to_le_bytes());
        b[8..12].copy_from_slice(&self.slot.to_le_bytes());
        b[12..16].copy_from_slice(&self.offset.to_le_bytes());
        b[16..20].copy_from_slice(&self.len.to_le_bytes());
        b
    }
    /// Writes one WIRE_SEALED.
    pub fn put<W: RecordPut>(&self, w: &mut W) -> Result<(), W::Full> {
        w.put_parts(tag::WIRE_SEALED, &[&self.fixed()])
    }
    /// Reads a WIRE_SEALED body. A tail is a breach: the record carries no bytes.
    pub fn read(body: &[u8]) -> Result<WireSealed, Bad> {
        if body.len() != 24 {
            return Err(Bad::Length);
        }
        if u32_at(body, 20) != 0 {
            return Err(Bad::Reserved);
        }
        let s = WireSealed {
            stream: u64_at(body, 0),
            slot: u32_at(body, 8),
            offset: u32_at(body, 12),
            len: u32_at(body, 16),
        };
        if s.len == 0 || s.stream == 0 {
            return Err(Bad::Value);
        }
        Ok(s)
    }
}

impl WireEnd {
    /// The 16 fixed bytes.
    pub fn fixed(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&self.stream.to_le_bytes());
        b[8..12].copy_from_slice(&self.how.to_le_bytes());
        b[12..16].copy_from_slice(&self.arg.to_le_bytes());
        b
    }
    /// Writes one WIRE_END.
    pub fn put<W: RecordPut>(&self, w: &mut W) -> Result<(), W::Full> {
        w.put_parts(tag::WIRE_END, &[&self.fixed()])
    }
    /// Reads a WIRE_END body.
    pub fn read(body: &[u8]) -> Result<WireEnd, Bad> {
        if body.len() != 16 {
            return Err(Bad::Length);
        }
        let e = WireEnd {
            stream: u64_at(body, 0),
            how: u32_at(body, 8),
            arg: u32_at(body, 12),
        };
        let how_ok = matches!(e.how, END_FLUSH | END_SHUTDOWN | END_FAILED);
        let arg_ok = e.how == END_FAILED || e.arg == 0 || e.arg == END_NO_BODY;
        if e.stream == 0 || !how_ok || !arg_ok {
            return Err(Bad::Value);
        }
        Ok(e)
    }
}

impl SessionRec {
    /// The 16 fixed bytes.
    pub fn fixed(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&self.flags.to_le_bytes());
        b[4..8].copy_from_slice(&self.stream_window.to_le_bytes());
        b[8..12].copy_from_slice(&self.conn_window.to_le_bytes());
        b
    }
    /// Writes the SESSION record.
    pub fn put<W: RecordPut>(&self, w: &mut W) -> Result<(), W::Full> {
        w.put_parts(tag::SESSION, &[&self.fixed()])
    }
    /// Reads a SESSION body (by prefix).
    pub fn read(body: &[u8]) -> Result<SessionRec, Bad> {
        let (fixed, _) = split(body, 16)?;
        let s = SessionRec {
            flags: u32_at(fixed, 0),
            stream_window: u32_at(fixed, 4),
            conn_window: u32_at(fixed, 8),
        };
        let multiplex = s.flags & S_MULTIPLEX != 0;
        // The two figures and the flag arrive together or not at all (E.2 item 6).
        if s.flags & !S_MULTIPLEX != 0
            || multiplex != (s.stream_window != 0)
            || multiplex != (s.conn_window != 0)
            || s.stream_window > s.conn_window
        {
            return Err(Bad::Value);
        }
        Ok(s)
    }
}

impl StreamReset {
    /// The 16 fixed bytes.
    pub fn fixed(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&self.stream.to_le_bytes());
        b[8..12].copy_from_slice(&self.code.to_le_bytes());
        b[12..16].copy_from_slice(&self.flags.to_le_bytes());
        b
    }
    /// Writes one STREAM_RESET.
    pub fn put<W: RecordPut>(&self, w: &mut W) -> Result<(), W::Full> {
        w.put_parts(tag::STREAM_RESET, &[&self.fixed()])
    }
    /// Reads a STREAM_RESET body.
    pub fn read(body: &[u8]) -> Result<StreamReset, Bad> {
        let (fixed, _) = split(body, 16)?;
        let r = StreamReset {
            stream: u64_at(fixed, 0),
            code: u32_at(fixed, 8),
            flags: u32_at(fixed, 12),
        };
        if r.stream == 0 || r.flags & !RESET_NOT_PROCESSED != 0 {
            return Err(Bad::Value);
        }
        Ok(r)
    }
}

/// Writes STREAM_BUSY (no body).
pub fn put_stream_busy<W: RecordPut>(w: &mut W) -> Result<(), W::Full> {
    w.put_parts(tag::STREAM_BUSY, &[])
}

/// Writes NO_NEW_STREAMS (no body).
pub fn put_no_new_streams<W: RecordPut>(w: &mut W) -> Result<(), W::Full> {
    w.put_parts(tag::NO_NEW_STREAMS, &[])
}

/// Why a record's body is not a record of its tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// Shorter than its fixed part, or (for a record without a tail) not exactly it.
    Length,
    /// A reserved field is not 0.
    Reserved,
    /// A WIRE_PART without bytes.
    EmptyPart,
    /// A number outside its values.
    Value,
    /// The record stream itself is cut or its head's `_r` is not 0.
    Framing,
}

/// One record of an answer, as far as the output scheme reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rec<'a> {
    /// WIRE_PART.
    Part(WirePart, &'a [u8]),
    /// WIRE_SEALED.
    Sealed(WireSealed),
    /// WIRE_END.
    End(WireEnd),
    /// SESSION.
    Session(SessionRec),
    /// STREAM_HEAD: the stream and its flags (the head records are not read here).
    Head {
        /// The stream announced.
        stream: u64,
        /// `SH_END_STREAM` or 0.
        flags: u32,
    },
    /// STREAM_OPENED.
    Opened(u64),
    /// STREAM_RESET.
    Reset(StreamReset),
    /// STREAM_BUSY.
    Busy,
    /// NO_NEW_STREAMS.
    NoNewStreams,
    /// CLOSE (`how`).
    Close(u32),
    /// Any other record: its tag and body.
    Other(u16, &'a [u8]),
}

/// The records of one answer, in order.
#[derive(Clone, Debug)]
pub struct Answer<'a> {
    rest: &'a [u8],
}

impl<'a> Answer<'a> {
    /// Over the bytes of an answer (after the shim's own records, if any).
    pub fn new(bytes: &'a [u8]) -> Self {
        Answer { rest: bytes }
    }
}

impl<'a> Iterator for Answer<'a> {
    type Item = Result<Rec<'a>, Bad>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let framing = |me: &mut Self| {
            me.rest = &[];
            Some(Err(Bad::Framing))
        };
        if self.rest.len() < REC_HEAD {
            return framing(self);
        }
        let t = u16::from_le_bytes([self.rest[0], self.rest[1]]);
        let r = u16::from_le_bytes([self.rest[2], self.rest[3]]);
        let len = u32_at(self.rest, 4) as usize;
        if r != 0 || self.rest.len() - REC_HEAD < len {
            return framing(self);
        }
        let end = REC_HEAD + len;
        let Some(step) = end.checked_next_multiple_of(8) else {
            return framing(self);
        };
        let Some(padding) = self.rest.get(end..step) else {
            return framing(self);
        };
        if padding.iter().any(|&byte| byte != 0) {
            return framing(self);
        }
        let body = &self.rest[REC_HEAD..end];
        self.rest = &self.rest[step..];
        Some(read(t, body))
    }
}

/// Reads one record body by its tag.
pub fn read(t: u16, body: &[u8]) -> Result<Rec<'_>, Bad> {
    Ok(match t {
        tag::WIRE_PART => {
            let (p, bytes) = WirePart::read(body)?;
            Rec::Part(p, bytes)
        }
        tag::WIRE_SEALED => Rec::Sealed(WireSealed::read(body)?),
        tag::WIRE_END => Rec::End(WireEnd::read(body)?),
        tag::SESSION => Rec::Session(SessionRec::read(body)?),
        tag::STREAM_HEAD => {
            let (fixed, _) = split(body, 16)?;
            Rec::Head {
                stream: u64_at(fixed, 0),
                flags: u32_at(fixed, 8),
            }
        }
        tag::STREAM_OPENED => Rec::Opened(u64_at(split(body, 8)?.0, 0)),
        tag::STREAM_RESET => Rec::Reset(StreamReset::read(body)?),
        tag::STREAM_BUSY if body.is_empty() => Rec::Busy,
        tag::NO_NEW_STREAMS if body.is_empty() => Rec::NoNewStreams,
        tag::STREAM_BUSY | tag::NO_NEW_STREAMS => return Err(Bad::Length),
        tag::CLOSE => Rec::Close(u32_at(split(body, 8)?.0, 0)),
        other => Rec::Other(other, body),
    })
}

fn split(body: &[u8], fixed: usize) -> Result<(&[u8], &[u8]), Bad> {
    if body.len() < fixed {
        return Err(Bad::Length);
    }
    Ok(body.split_at(fixed))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    let mut v = [0u8; 4];
    v.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(v)
}

/// A plain record buffer: what the reference host and the tests collect an answer in, and the encoder the
/// reference transport writes with when it has no contract writer.
#[derive(Default, Debug, Clone)]
pub struct Buf(pub Vec<u8>);

impl RecordPut for Buf {
    type Full = std::convert::Infallible;
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Self::Full> {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        self.0.extend_from_slice(&tag.to_le_bytes());
        self.0.extend_from_slice(&0u16.to_le_bytes());
        self.0.extend_from_slice(&(len as u32).to_le_bytes());
        for p in parts {
            self.0.extend_from_slice(p);
        }
        let padded = self.0.len().next_multiple_of(8);
        self.0.resize(padded, 0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_record_reads_back_what_was_written() {
        let mut b = Buf::default();
        let part = WirePart {
            stream: 1,
            class: WIRE_PAYLOAD,
        };
        let sealed = WireSealed {
            stream: 1,
            slot: 0,
            offset: 3,
            len: 9,
        };
        let end = WireEnd {
            stream: 1,
            how: END_FLUSH,
            arg: END_NO_BODY,
        };
        let session = SessionRec {
            flags: S_MULTIPLEX,
            stream_window: 1 << 20,
            conn_window: 4 << 20,
        };
        let reset = StreamReset {
            stream: 3,
            code: 7,
            flags: RESET_NOT_PROCESSED,
        };
        let Ok(()) = session.put(&mut b);
        let Ok(()) = part.put(&mut b, b"abc");
        let Ok(()) = sealed.put(&mut b);
        let Ok(()) = end.put(&mut b);
        let Ok(()) = reset.put(&mut b);
        let Ok(()) = put_stream_busy(&mut b);
        let Ok(()) = put_no_new_streams(&mut b);
        let got: Vec<_> = Answer::new(&b.0).collect();
        assert_eq!(
            got,
            vec![
                Ok(Rec::Session(session)),
                Ok(Rec::Part(part, &b"abc"[..])),
                Ok(Rec::Sealed(sealed)),
                Ok(Rec::End(end)),
                Ok(Rec::Reset(reset)),
                Ok(Rec::Busy),
                Ok(Rec::NoNewStreams),
            ]
        );
    }

    #[test]
    fn the_answer_iterator_accounts_for_the_whole_aligned_record() {
        let mut buf = Buf::default();
        let Ok(()) = WirePart {
            stream: 1,
            class: WIRE_PAYLOAD,
        }
        .put(&mut buf, b"x");
        let last = buf.0.len() - 1;
        assert_eq!(Answer::new(&buf.0[..last]).next(), Some(Err(Bad::Framing)));
        buf.0[last] = 1;
        let mut answer = Answer::new(&buf.0);
        assert_eq!(answer.next(), Some(Err(Bad::Framing)));
        assert!(answer.next().is_none());
    }

    #[test]
    fn the_fixed_parts_have_their_frozen_sizes() {
        assert_eq!(
            WirePart {
                stream: 0,
                class: WIRE_CONTROL
            }
            .fixed()
            .len(),
            16
        );
        assert_eq!(
            WireSealed {
                stream: 1,
                slot: 0,
                offset: 0,
                len: 1
            }
            .fixed()
            .len(),
            24
        );
        assert_eq!(
            WireEnd {
                stream: 1,
                how: END_FAILED,
                arg: 0
            }
            .fixed()
            .len(),
            16
        );
    }

    #[test]
    fn a_part_without_bytes_a_sealed_with_a_tail_and_a_wrong_number_are_refused() {
        let empty = WirePart {
            stream: 1,
            class: WIRE_CONTROL,
        }
        .fixed();
        assert_eq!(WirePart::read(&empty), Err(Bad::EmptyPart));
        let mut sealed = WireSealed {
            stream: 1,
            slot: 0,
            offset: 0,
            len: 4,
        }
        .fixed()
        .to_vec();
        sealed.push(b'x');
        assert_eq!(WireSealed::read(&sealed), Err(Bad::Length));
        let end = WireEnd {
            stream: 1,
            how: 9,
            arg: 0,
        }
        .fixed();
        assert_eq!(WireEnd::read(&end), Err(Bad::Value));
        let session = SessionRec {
            flags: S_MULTIPLEX,
            stream_window: 0,
            conn_window: 0,
        }
        .fixed();
        assert_eq!(SessionRec::read(&session), Err(Bad::Value));
    }
}
